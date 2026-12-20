import { Queue } from './queue.mjs';
import { appCredential } from './app-token.mjs';
import { digest,signMission,verifyWebhook,wrap,unwrap } from './protocol.mjs';
const api='/repos/';
const reason=(status)=>Object.assign(Error('GitHub HTTP '+status),{status,transient:status===429||status>=500});
const res=(x,status=200)=>Response.json(x,{status});
const strictRepo=x=>typeof x==='string'&&/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(x);
async function readLimit(req,max){
 if(!req.body)throw Object.assign(Error('missing body'),{status:400});
 const r=req.body.getReader(), chunks=[];let n=0;
 for(;;){const {done,value}=await r.read();if(done)break;n+=value.length;if(n>max){await r.cancel();throw Object.assign(Error('too large'),{status:413});}chunks.push(value);}
 const b=new Uint8Array(n);let i=0;for(const c of chunks){b.set(c,i);i+=c.length;}return b;
}
export function github(env, net=(...args)=>globalThis.fetch(...args)) {
 const lab=env.DOT_LAB_REPO, code=env.DOT_FIXTURE_REPO, pr=Number(env.DOT_MAILBOX_PR), receiptIssue=Number(env.DOT_RECEIPT_ISSUE);
 if(!strictRepo(lab)||!strictRepo(code)||!Number.isSafeInteger(pr)||!Number.isSafeInteger(receiptIssue)||pr<1||receiptIssue<1||pr===receiptIssue)throw Error('invalid bindings');
 const pathComments=api+lab+'/issues/'+pr+'/comments';
 const destination='https://api.github.com'+api+lab+'/issues/'+receiptIssue;
 async function gh(path,token,body){
  if(typeof token!=='string'||!token)throw Error('missing scoped credential');
  let response;try{response=await net('https://api.github.com'+path,{method:body?'POST':'GET',redirect:'manual',headers:{authorization:'Bearer '+token,accept:'application/vnd.github+json','user-agent':'sentinela-dot-bridge','x-github-api-version':'2022-11-28',...(body?{'content-type':'application/json'}:{})},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(5000)});}
  catch{throw Object.assign(Error('GitHub network or timeout'),{transient:true});}
  if(!response.ok)throw reason(response.status);return response.json();
 }
 const test=env.DOT_USE_TEST_TOKEN==='1';
 const app={clientId:env.DOT_APP_CLIENT_ID,installationId:Number(env.DOT_APP_INSTALLATION_ID),repoId:Number(env.DOT_LAB_REPO_ID),privateJwk:env.DOT_APP_PRIVATE_JWK,network:net};
 const credential=test ? async()=>env.DOT_MAILBOX_TOKEN : appCredential({...app,profile:'lab-reader',readContents:env.DOT_FIXTURE_WITH_LAB_APP==='1'&&lab===code});
 const writer=test ? credential : env.DOT_LAB_PR_WRITE==='1'?appCredential({...app,profile:'lab-pr-sender'}):null;
 const identity=c=>c.user?.login===env.DOT_ISSUER_LOGIN&&c.user?.type===env.DOT_ISSUER_TYPE&&(c.performed_via_github_app?.slug??null)===(env.DOT_ISSUER_APP||null);
 return {
  async publish(j){
   if(!writer)throw Error('PR sender disabled');
   const {alg,...jwk}=JSON.parse(env.DOT_SIGN_PRIVATE_JWK);
   if(jwk.kty!=='OKP'||jwk.crv!=='Ed25519'||(alg&&!['Ed25519','EdDSA'].includes(alg)))throw Error('wrong signing key type');
   const key=await crypto.subtle.importKey('jwk',jwk,'Ed25519',false,['sign']);
   const {id,repo,sha,path,expected,kind,created,expires,dotUntil}=j;
   const body=wrap('SENTINELA-DOT/1',j.v9Envelope??await signMission({v:1,to:'dot',id,repo,sha,path,expected,kind,created,expires,dotUntil,mailboxRepo:lab,pr,maxLocalSeconds:300},key,env.DOT_SIGN_KEY_ID));
   if(j.attempts>1){
    const recent=await gh(pathComments+'?per_page=30&sort=created&direction=desc',await credential());
    const old=recent.find(c=>identity(c)&&c.body===body);if(old)return old.id;
   }
   const c=await gh(pathComments,await writer(),{body});if(!identity(c)||c.body!==body||!Number.isSafeInteger(c.id))throw Error('unexpected sender identity');return c.id;
  },
  async fallback(j){
   if(j.repo!==code||!/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(j.path)||!/^[a-f0-9]{40}$/.test(j.sha))throw Error('fixture outside allowlist');
   const file=await gh(api+code+'/contents/'+j.path+'?ref='+j.sha,env.DOT_FIXTURE_WITH_LAB_APP==='1'&&lab===code?await credential():env.DOT_FIXTURE_READ_TOKEN);
   if(file.type!=='file'||file.encoding!=='base64'||typeof file.content!=='string'||file.size<0||file.size>4096||file.content.length>8192)throw Error('invalid fixture');
   const b=Uint8Array.from(atob(file.content),c=>c.charCodeAt(0));if(b.length!==file.size)throw Error('invalid size');
   return digest(b);
  },
  async receipt(req){
   const bytes=await readLimit(req,64*1024);
   if(!await verifyWebhook(env.DOT_RECEIPT_WEBHOOK_SECRET,req.headers.get('x-hub-signature-256'),bytes))throw Object.assign(Error('bad signature'),{status:401});
   if(req.headers.get('x-github-event')!=='issue_comment')return null;
   const e=JSON.parse(new TextDecoder().decode(bytes));
   if(e.action!=='created'||e.repository?.id!==Number(env.DOT_LAB_REPO_ID)||e.repository?.full_name!==lab||e.issue?.number!==receiptIssue||e.issue?.pull_request||!Number.isSafeInteger(e.comment?.id)||e.comment.id<=0)return null;
   if(e.comment.user?.login!==env.DOT_RECEIVER_LOGIN||!e.comment.body?.startsWith('SENTINELA-DOT-RECEIPT/1\n'))return null;
   const c=await gh(api+lab+'/issues/comments/'+e.comment.id,await credential());
   if(c.id!==e.comment.id||c.issue_url!==destination||c.user?.type!=='User'||c.user?.login!==env.DOT_RECEIVER_LOGIN||c.author_association!=='OWNER'||c.performed_via_github_app?.slug!==env.DOT_RECEIVER_APP||c.body!==e.comment.body)throw Object.assign(Error('receipt identity mismatch'),{status:403});
   const r=unwrap('SENTINELA-DOT-RECEIPT/1',c.body);
   if(r?.v!==1||Object.keys(r).sort().join(',')!=='digest,id,sha,v')throw Object.assign(Error('bad result'),{status:400});
   return {...r,comment:c.id};
  }
 };
}
export class DotBridge {
 constructor(state,env){this.env=env;this.io=github(env);this.queue=new Queue(state.storage,this.io,env.DOT_FIXTURE_REPO,{restoreOnly:env.DOT_RESTORE_ONLY==='1'});}
 async alarm(){return this.queue.tick();}
 async fetch(req){
  const p=new URL(req.url).pathname,n=Date.now();
  try{
   if(req.method==='POST'&&p==='/receipt'){
    const r=await this.io.receipt(req);return r?res(await this.queue.acceptReceipt(r,n)):res({ignored:true},202);
   }
   if(p==='/v9-ingress'&&req.method==='POST'){
    const {m,o,dot}=JSON.parse(new TextDecoder().decode(await readLimit(req,12000)));
    return res(await this.queue.admitV9(m,o,dot,n),202);
   }
   if(/^\/v9-result\/[a-f0-9]{64}$/.test(p)&&req.method==='GET'){
    const id=p.split('/').pop(), j=(await this.queue.snapshot()).jobs[id];
    return j?.v9Envelope?res({id,status:j.status,proof:j.proof??null}):res({error:'not found'},404);
   }
   // Accessible through the Durable Object binding only. No routes below are proxied publicly.
   if(p==='/enqueue'&&req.method==='POST')return res(await this.queue.enqueue(JSON.parse(new TextDecoder().decode(await readLimit(req,4096))),n),202);
   if(p==='/policy'&&req.method==='POST')return res(await this.queue.policy(JSON.parse(new TextDecoder().decode(await readLimit(req,256))).enabled,n));
   if(p==='/archive-plan'&&req.method==='POST')return res(await this.queue.planArchive());
   if((p==='/archive-finalize'||p==='/archive-restore')&&req.method==='POST'){
    const a=JSON.parse(new TextDecoder().decode(await readLimit(req,24*1024)));
    return res(await this.queue.installArchive(a,n,{restore:p==='/archive-restore'}));
   }
   if(p==='/state'&&req.method==='GET')return res(await this.queue.snapshot());
   return res({error:'not found'},404);
  }catch(e){return res({error:e.status&&e.status<500?'request refused':'bridge unavailable'},e.status&&e.status<500?e.status:503);}
 }
}
export default {async fetch(req,env){
 if(req.method!=='POST'||new URL(req.url).pathname!=='/github/dot-receipt')return res({error:'not found'},404);
 const target=env.DOT_BRIDGE.get(env.DOT_BRIDGE.idFromName('dot-bridge-v1'));
 return target.fetch(new Request('https://sentinela.internal/receipt',req));
}};
