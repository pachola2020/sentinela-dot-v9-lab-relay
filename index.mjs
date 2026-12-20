import bridge,{DotBridge} from './worker.mjs';
import broker,{V9Broker} from './v9-transport/broker-worker.mjs';
import {verifyWebhook} from './protocol.mjs';
export {DotBridge,V9Broker};
const json=(r,n=200)=>Response.json(r,{status:n});
const hex=(v,n)=>typeof v==='string'&&v.length===n&&/^[a-f0-9]+$/.test(v);
const positive=v=>Number.isSafeInteger(Number(v))&&Number(v)>0;
function active(e){
 return e.DOT_PUBLIC_ENABLE==='1'&&e.DOT_LAB_REPO===e.DOT_FIXTURE_REPO&&
 /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(e.DOT_LAB_REPO??'')&&positive(e.DOT_LAB_REPO_ID)&&
 positive(e.DOT_MAILBOX_PR)&&positive(e.DOT_RECEIPT_ISSUE)&&e.DOT_MAILBOX_PR!==e.DOT_RECEIPT_ISSUE&&
 e.DOT_USE_TEST_TOKEN!=='1';
}
async function arm(req,e){
 const now=Date.now(),deadline=Date.parse(e.LAB_CANARY_ARMED_UNTIL??'');
 if(!Number.isFinite(deadline)||deadline<=now||deadline-now>3600000)return json({status:'disabled'},503);
 const r=req.body?.getReader();if(!r)return json({status:'unauthorized'},401);
 const bytes=new Uint8Array(128);let n=0;
 for(;;){const x=await r.read();if(x.done)break;if(n+x.value.length>128){await r.cancel();return json({status:'unauthorized'},401);}bytes.set(x.value,n);n+=x.value.length;}
 const body=bytes.slice(0,n);
 if(!await verifyWebhook(e.LAB_CANARY_CONTROL,req.headers.get('x-hub-signature-256'),body)||
 new TextDecoder().decode(body)!=='sentinela-dot-arm-v1')return json({status:'unauthorized'},401);
 if(!hex(e.LAB_FIXTURE_SHA,40)||!hex(e.LAB_FIXTURE_DIGEST,64)||
 !/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(e.LAB_FIXTURE_PATH??''))return json({status:'configuration required'},503);
 const ns=e.DOT_BRIDGE,target=ns.get(ns.idFromName('dot-bridge-v1'));
 const run=(path,data)=>target.fetch('https://internal/'+path,{method:'POST',body:JSON.stringify(data)});
 if(!(await run('policy',{enabled:true})).ok)return json({status:'not armed'},503);
 return run('enqueue',{repo:e.DOT_LAB_REPO,sha:e.LAB_FIXTURE_SHA,path:e.LAB_FIXTURE_PATH,kind:'hash_fixture',expected:e.LAB_FIXTURE_DIGEST,priority:'critical',ttlMs:240000});
}
export default {async fetch(req,e){
 const p=new URL(req.url).pathname;
 if(req.method==='GET'&&p==='/healthz')return json({service:'sentinela-dot-relay',enabled:active(e)});
 if(req.method!=='POST'||!active(e))return json({status:'not found'},404);
 if(p==='/lab/arm')return arm(req,e);
 if(p!=='/github/events')return json({status:'not found'},404);
 const event=req.headers.get('x-github-event');
 if(event==='create')return broker.fetch(new Request('https://relay.internal/github/create',req),e);
 if(event==='issue_comment')return bridge.fetch(new Request('https://relay.internal/github/dot-receipt',req),e);
 return json({status:'ignored'},202);
}};
