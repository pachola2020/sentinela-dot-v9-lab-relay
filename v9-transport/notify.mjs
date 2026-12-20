import {verifyWebhook,verifyMission,wrap} from '../protocol.mjs';

const branch=/^resposta\/dot-v9-([a-f0-9]{64})$/;
export async function notify({enabled,event,secret,pin,ref,file,claim,post,clock=Date.now}){
 if(enabled!==true)return {status:'off'};
 const REPO=pin?.repo,REPO_ID=pin?.repoId;
 if(!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(REPO??'')||!Number.isSafeInteger(REPO_ID)||REPO_ID<1||!Number.isSafeInteger(pin.install)||pin.install<1||
 !Number.isSafeInteger(pin.pr)||pin.pr<1||!/^[a-f0-9]{40}$/.test(pin.fixtureSha??''))throw Error('broker scope not configured');
 if(event.kind!=='create'||event.bytes?.byteLength>65536)return {status:'ignored'};
 if(!await verifyWebhook(secret,event.signature,event.bytes))return {status:'unauthorized'};
 let d;try{d=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(event.bytes));}catch{return {status:'invalid'};}
 const match=branch.exec(d.ref??'');
 if(!match||d.ref_type!=='branch'||d.repository?.full_name!==REPO||d.repository?.id!==REPO_ID||d.installation?.id!==pin.install)return {status:'ignored'};
 const commit=await ref(d.ref);
 if(!/^[a-f0-9]{40}$/.test(commit??''))throw Error('unresolved branch');
 // GitHub create payload lacks head SHA; read once and fetch content at immutable SHA.
 const envelope=await file(commit);
 const proof=await verifyMission(envelope,{[pin.keyId]:pin.key},{repo:REPO,mailboxRepo:REPO,pr:pin.pr},clock());
 if(proof.id!==match[1]||proof.sha!==pin.fixtureSha)throw Error('branch/evidence mismatch');
 if(!await claim(proof.id))return {duplicate:true};
 if(clock()>=proof.dotUntil)return {status:'expired'};
 try{
  const comment=await post(pin.pr,wrap('SENTINELA-DOT/1',envelope));
  if(!Number.isSafeInteger(comment)||comment<1)throw Error('no verified publication');
  return {status:'posted',comment,id:proof.id,commit};
 }catch{
  // Deliberately no second POST. Reconciliation is read-only until a verified outcome is available.
  return {status:'unconfirmed',id:proof.id,commit};
 }
}
