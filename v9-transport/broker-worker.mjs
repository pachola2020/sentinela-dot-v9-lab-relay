import {appCredential} from '../app-token.mjs';
import {notify} from './notify.mjs';
const filePath='ponte/dot-missao.json';
const reply=(obj,n=200)=>Response.json(obj,{status:n});
async function bounded(req){
 const r=req.body?.getReader();if(!r)throw Error('missing input');
 let n=0;const chunks=[];
 while(true){const x=await r.read();if(x.done)break;n+=x.value.byteLength;if(n>65536){await r.cancel();throw Error('event too large');}chunks.push(x.value);}
 const bytes=new Uint8Array(n);let pos=0;for(const x of chunks){bytes.set(x,pos);pos+=x.length;}return bytes;
}
export default {
 async fetch(req,env){
  if(req.method!=='POST'||new URL(req.url).pathname!=='/github/create')return reply({status:'not found'},404);
  if(env.V9_BROKER_ENABLED!=='1')return reply({status:'off'},503);
  const ns=env.V9_BROKER;
  return ns.get(ns.idFromName('v9-dot-lab')).fetch(req);
 }
};
export class V9Broker {
 constructor(state,env){this.state=state;this.env=env;}
 async fetch(req){
  if(this.env.V9_BROKER_ENABLED!=='1')return reply({status:'off'},503);
  const env=this.env;let bytes;try{bytes=await bounded(req);}catch{return reply({status:'bad body'},413);}
  try{
   const repo=env.DOT_LAB_REPO,repoId=Number(env.DOT_LAB_REPO_ID),ownerId=Number(env.V9_MAILBOX_OWNER_ID);
   if(!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo??'')||!Number.isSafeInteger(repoId)||repoId<1||!Number.isSafeInteger(ownerId)||ownerId<1)return reply({status:'configuration required'},503);
   const install=Number(env.V9_APP_INSTALL_ID),pr=Number(env.V9_PR_NUMBER),bot=Number(env.V9_BOT_USER_ID);
   if(!Number.isSafeInteger(bot)||bot<1||!/^[-a-z0-9]+$/.test(env.V9_APP_SLUG??''))return reply({status:'configuration required'},503);
   this.credential??=appCredential({clientId:env.V9_APP_CLIENT_ID,installationId:install,repoId,privateJwk:env.V9_APP_PRIVATE_JWK,readContents:true});
   const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(env.V9_WORKER_PUBLIC_RAW),c=>c.charCodeAt(0)),'Ed25519',false,['verify']);
   const gh=async(path,body)=>{
    const r=await fetch('https://api.github.com/repos/'+repo+'/'+path,{method:body===undefined?'GET':'POST',redirect:'manual',signal:AbortSignal.timeout(5000),
    headers:{authorization:'Bearer '+await this.credential(),accept:'application/vnd.github+json','content-type':'application/json','user-agent':'sentinela-dot-v9-lab','x-github-api-version':'2022-11-28'},body:body===undefined?undefined:JSON.stringify(body)});
    if(!r.ok)throw Error('GitHub refused');
    return r.json();
   };
   const out=await notify({
    enabled:true,event:{kind:req.headers.get('x-github-event'),bytes,signature:req.headers.get('x-hub-signature-256')},
    secret:env.V9_GITHUB_HOOK_SECRET,pin:{repo,repoId,install,pr,fixtureSha:env.V9_FIXTURE_SHA,keyId:env.V9_WORKER_KEY_ID,key},
    ref:async name=>(await gh('git/ref/heads/'+name)).object?.sha,
    async file(commit){
     const f=await gh('contents/'+filePath+'?ref='+commit);
     if(f.type!=='file'||f.encoding!=='base64'||typeof f.content!=='string'||f.content.length>12000)throw Error('invalid Git object');
     return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(f.content),c=>c.charCodeAt(0))));
    },
    claim:id=>this.state.storage.transaction(async t=>{
     const key='claim:'+id,d='budget:'+new Date().toISOString().slice(0,10),n=(await t.get(d))??0;
     if(await t.get(key)||n>=1)return false; // one canary per UTC day; held on ambiguity
     await t.put(key,{at:Date.now()});await t.put(d,n+1);
     return true;
    }),
    async post(n,body){
     const i=await gh('issues/'+n);
     if(i.number!==pr||i.state!=='open'||!i.pull_request||i.user?.id!==ownerId)throw Error('wrong mailbox');
     const c=await gh('issues/'+n+'/comments',{body});
     if(c.body!==body||c.user?.id!==bot||c.user.type!=='Bot'||c.user.login!==env.V9_APP_SLUG+'[bot]'||
       (c.performed_via_github_app&&c.performed_via_github_app.slug!==env.V9_APP_SLUG))throw Error('unexpected sender');
     return c.id;
    }
   });
   return reply(out,out.status==='unauthorized'?401:200);
  }catch{return reply({status:'refused or unavailable'},503);}
 }
}
