import assert from 'node:assert/strict';
import {test} from 'node:test';
import app from './index.mjs';
import {digest,encode,signMission} from './protocol.mjs';
test('V9 ingress needs both signatures and pins input; original envelope preserved',async()=>{
 const kp=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']),now=Date.now(), repo='lab/name',sha='a'.repeat(40), path='fixtures/dot/v9.txt',expected='b'.repeat(64),kind='hash_fixture',ctl='synthetic-checking-secret-for-tests-0000';
 const id=await digest(JSON.stringify([1,kind,repo,sha,path,expected]));
 const m={v:1,to:'dot',kind,id,repo,sha,path,expected,created:now,expires:now+240000,dotUntil:now+140000,mailboxRepo:repo,pr:13,maxLocalSeconds:300};
 const envelope=await signMission(m,kp.privateKey,'isolated-v9-1');
 const calls=[];
 const cfg={DOT_PUBLIC_ENABLE:'1',DOT_V9_INGRESS:'1',DOT_V9_PUBLIC_RAW:Buffer.from(await crypto.subtle.exportKey('raw',kp.publicKey)).toString('base64'),
  DOT_LAB_PR_WRITE:'1',DOT_LAB_REPO:repo,DOT_FIXTURE_REPO:repo,DOT_LAB_REPO_ID:'42',DOT_MAILBOX_PR:'13',DOT_RECEIPT_ISSUE:'14',
  LAB_FIXTURE_SHA:sha,LAB_FIXTURE_PATH:path,LAB_FIXTURE_DIGEST:expected,LAB_CANARY_CONTROL:ctl,LAB_CANARY_ARMED_UNTIL:new Date(now+300000).toISOString(),
  DOT_BRIDGE:{idFromName:x=>x,get:()=>({fetch:(url,o)=>{calls.push({url,o});return Promise.resolve(Response.json({ok:true},{status:202}));}})}};
 const mac=await crypto.subtle.importKey('raw',encode(ctl),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const request=async(data,ok=true,route='/lab/v9-envelope')=>{
  const str=typeof data==='string'?data:JSON.stringify(data);
  const sig=ok?Buffer.from(await crypto.subtle.sign('HMAC',mac,encode(str))).toString('hex'):'0'.repeat(64);
  return new Request('https://lab.example'+route,{method:'POST',body:str,headers:{'x-hub-signature-256':'sha256='+sig}});
 };
 assert.equal((await app.fetch(await request(envelope),{...cfg,DOT_PUBLIC_ENABLE:'0'})).status,404);
 assert.equal((await app.fetch(await request(envelope,false),cfg)).status,401);
 assert.equal((await app.fetch(await request({...envelope,payload:'aaa'}),cfg)).status,403);
 assert.equal((await app.fetch(await request(envelope),{...cfg,LAB_FIXTURE_SHA:'c'.repeat(40)})).status,403);
 assert.equal((await app.fetch(await request('',true,'/lab/arm'),cfg)).status,404);
 assert.equal(calls.length,0);
 const r=await app.fetch(await request(envelope),cfg);assert.equal(r.status,202);
 assert.deepEqual(JSON.parse(calls[0].o.body),{m,o:envelope,dot:true});
 assert.equal((await app.fetch(await request('v9-result:'+('c'.repeat(64)),true,'/lab/v9-result'),cfg)).status,400);
 assert.equal((await app.fetch(await request('v9-result:'+id,true,'/lab/v9-result'),cfg)).status,202);
});
