import bridge,{DotBridge} from './worker.mjs';
import broker,{V9Broker} from './v9-transport/broker-worker.mjs';
import {verifyWebhook,signMission} from './protocol.mjs';
import {appCredential} from './app-token.mjs';
export {DotBridge,V9Broker};
const json=(r,n=200)=>Response.json(r,{status:n});
const hex=(v,n)=>typeof v==='string'&&v.length===n&&/^[a-f0-9]+$/.test(v);
const positive=v=>Number.isSafeInteger(Number(v))&&Number(v)>0;
function scoped(e){
 return e.DOT_LAB_REPO===e.DOT_FIXTURE_REPO&&
 /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(e.DOT_LAB_REPO??'')&&positive(e.DOT_LAB_REPO_ID)&&
 positive(e.DOT_MAILBOX_PR)&&positive(e.DOT_RECEIPT_ISSUE)&&e.DOT_MAILBOX_PR!==e.DOT_RECEIPT_ISSUE&&
 e.DOT_USE_TEST_TOKEN!=='1';
}
function active(e){return e.DOT_PUBLIC_ENABLE==='1'&&scoped(e);}
async function command(req,e){
 const r=req.body?.getReader();if(!r)return null;
 const bytes=new Uint8Array(128);let n=0;
 for(;;){const x=await r.read();if(x.done)break;if(n+x.value.length>128){await r.cancel();return null;}bytes.set(x.value,n);n+=x.value.length;}
 const body=bytes.slice(0,n);
 if(!await verifyWebhook(e.LAB_CANARY_CONTROL,req.headers.get('x-hub-signature-256'),body))return null;
 return new TextDecoder().decode(body);
}
async function arm(req,e){
 const now=Date.now(),deadline=Date.parse(e.LAB_CANARY_ARMED_UNTIL??'');
 if(!Number.isFinite(deadline)||deadline<=now||deadline-now>3600000)return json({status:'disabled'},503);
 const verb=await command(req,e);
 if(verb==='sentinela-dot-preflight-v1')return preflight(e);
 if(verb!=='sentinela-dot-arm-v1')return json({status:'unauthorized'},401);
 if(!hex(e.LAB_FIXTURE_SHA,40)||!hex(e.LAB_FIXTURE_DIGEST,64)||
 !/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(e.LAB_FIXTURE_PATH??''))return json({status:'configuration required'},503);
 const ns=e.DOT_BRIDGE,target=ns.get(ns.idFromName('dot-bridge-v1'));
 const run=(path,data)=>target.fetch('https://internal/'+path,{method:'POST',body:JSON.stringify(data)});
 if(!(await run('policy',{enabled:true})).ok)return json({status:'not armed'},503);
 return run('enqueue',{repo:e.DOT_LAB_REPO,sha:e.LAB_FIXTURE_SHA,path:e.LAB_FIXTURE_PATH,kind:'hash_fixture',expected:e.LAB_FIXTURE_DIGEST,priority:'critical',ttlMs:240000});
}
async function preflight(e){
 const result={ed25519:false,app:false,mailbox:false,credentialHttpStatus:null,mailboxHttpStatus:null};
 try{
  const {alg,...signing}=JSON.parse(e.DOT_SIGN_PRIVATE_JWK);
  await crypto.subtle.importKey('jwk',signing,'Ed25519',false,['sign']);
  result.ed25519=true;
 } catch {}
 let token;
 try{
  const get=appCredential({clientId:e.DOT_APP_CLIENT_ID,installationId:Number(e.DOT_APP_INSTALLATION_ID),repoId:Number(e.DOT_LAB_REPO_ID),privateJwk:e.DOT_APP_PRIVATE_JWK,readContents:true});
  token=await get();
  result.app=true;
 }catch(ex){result.credentialHttpStatus=Number.isSafeInteger(ex.status)?ex.status:null;result.credentialError=['SyntaxError','DataError','TypeError','OperationError'].includes(ex.name)?ex.name:'other';}
 if(token)try{
  const r=await fetch('https://api.github.com/repos/'+e.DOT_LAB_REPO+'/issues/'+e.DOT_MAILBOX_PR,{redirect:'manual',signal:AbortSignal.timeout(5000),headers:{authorization:'Bearer '+token,accept:'application/vnd.github+json','user-agent':'sentinela-dot-relay'}});
  result.mailboxHttpStatus=r.status;
  if(r.ok){const x=await r.json();result.mailbox=x.number===Number(e.DOT_MAILBOX_PR)&&x.state==='open'&&!!x.pull_request;}
 }catch{}
 return json(result);
}
// Separate diagnostic: no queue, alarms, webhook changes or valid comment.
async function diagnostics(req,e){
 const until=Date.parse(e.DOT_LAB_DIAGNOSTIC_UNTIL??''), now=Date.now();
 if(await command(req,e)!=='sentinela-dot-transport-diagnostic-v1')return json({status:'unauthorized'},401);
 if(!scoped(e)||String(e.DOT_PUBLIC_ENABLE)!=='0'||!(until>now&&until-now<=600000))return json({status:'not found',guard:!scoped(e)?'scope':String(e.DOT_PUBLIC_ENABLE)!=='0'?'relay':'window'},404);
 const result={sign:'failed',credential:'not-run',commentStatus:null,unexpectedWrite:false};
 try {
  const {alg,...jwk}=JSON.parse(e.DOT_SIGN_PRIVATE_JWK);
  if(jwk.kty!=='OKP'||jwk.crv!=='Ed25519'||(alg&&!['Ed25519','EdDSA'].includes(alg)))return json(result);
  const key=await crypto.subtle.importKey('jwk',jwk,'Ed25519',false,['sign']);
  const proof=await signMission({probe:'not-a-mission'},key,'diagnostic-only');
  if(proof.signature.length!==86)return json(result);
  result.sign='ok';
 } catch {return json(result);}
 let token;
 try {
  const get=appCredential({clientId:e.DOT_APP_CLIENT_ID,installationId:Number(e.DOT_APP_INSTALLATION_ID),repoId:Number(e.DOT_LAB_REPO_ID),privateJwk:e.DOT_APP_PRIVATE_JWK,readContents:e.DOT_FIXTURE_WITH_LAB_APP==='1',profile:e.DOT_LAB_PR_WRITE==='1'?'lab-pr-sender':'legacy'});
  token=await get(); result.credential='ok';
 } catch(ex){
  result.credential=Number.isSafeInteger(ex.status)?ex.status:'failed'; return json(result);
 }
 try {
  const r=await fetch('https://api.github.com/repos/'+e.DOT_LAB_REPO+'/issues/'+e.DOT_MAILBOX_PR+'/comments',{method:'POST',redirect:'manual',signal:AbortSignal.timeout(5000),headers:{authorization:'Bearer '+token,accept:'application/vnd.github+json','content-type':'application/json','user-agent':'sentinela-dot-bridge','x-github-api-version':'2022-11-28'},body:'{}'});
  result.commentStatus=r.status; result.unexpectedWrite=r.ok;
 } catch {}
 return json(result);
}
export default {async fetch(req,e){
 const p=new URL(req.url).pathname;
 if(req.method==='GET'&&p==='/healthz')return Response.json({service:'sentinela-dot-relay',enabled:active(e)},{headers:{'x-relay-revision':'pr-scope-1'}});
 if(req.method==='POST'&&p==='/lab/diagnostics')return diagnostics(req,e);
 if(req.method!=='POST'||!active(e))return json({status:'not found'},404);
 if(p==='/lab/arm')return arm(req,e);
 if(p!=='/github/events')return json({status:'not found'},404);
 const event=req.headers.get('x-github-event');
 if(event==='create')return broker.fetch(new Request('https://relay.internal/github/create',req),e);
 if(event==='issue_comment')return bridge.fetch(new Request('https://relay.internal/github/dot-receipt',req),e);
 return json({status:'ignored'},202);
}};
