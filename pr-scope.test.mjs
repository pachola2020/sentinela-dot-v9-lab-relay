import test from 'node:test';
import assert from 'node:assert/strict';
import {github} from './worker.mjs';
const pin='a'.repeat(40);
test('only PR transport uses the isolated PR-write token; fallback uses a different read-scoped token',async ()=>{
 const rsa=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
 const ed=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
 const e={DOT_LAB_REPO:'example/lab',DOT_FIXTURE_REPO:'example/lab',DOT_MAILBOX_PR:13,DOT_RECEIPT_ISSUE:14,DOT_LAB_REPO_ID:111,DOT_FIXTURE_WITH_LAB_APP:'1',DOT_LAB_PR_WRITE:'1',DOT_APP_CLIENT_ID:'lab',DOT_APP_INSTALLATION_ID:88,DOT_APP_PRIVATE_JWK:JSON.stringify(await crypto.subtle.exportKey('jwk',rsa.privateKey)),DOT_SIGN_PRIVATE_JWK:JSON.stringify(await crypto.subtle.exportKey('jwk',ed.privateKey)),DOT_SIGN_KEY_ID:'lab',DOT_ISSUER_LOGIN:'lab[bot]',DOT_ISSUER_TYPE:'Bot',DOT_ISSUER_APP:'lab'};
 const sender={user:{login:'lab[bot]',type:'Bot'},performed_via_github_app:{slug:'lab'}};
 const calls=[];
 const api=async(url,o)=>{
  calls.push([url,o.method]);assert.equal(o.redirect,'manual');
  if(url.endsWith('/access_tokens')){
   const q=JSON.parse(o.body);assert.deepEqual(q.repository_ids,[111]);
   const rw=q.permissions.pull_requests==='write';
   assert.deepEqual(q.permissions,rw?{pull_requests:'write'}:{contents:'read',issues:'read',pull_requests:'read'});
   return Response.json({token:rw?'writer':'reader',expires_at:new Date(Date.now()+600000).toISOString()});
  }
  if(o.method==='POST'){
   assert.equal(url,'https://api.github.com/repos/example/lab/issues/13/comments');
   assert.equal(o.headers.authorization,'Bearer writer');
   return Response.json({id:1,...sender,body:JSON.parse(o.body).body});
  }
  assert.equal(o.headers.authorization,'Bearer reader');
  return Response.json({type:'file',encoding:'base64',size:1,content:'YQ=='});
 };
 const j={id:'a'.repeat(64),repo:'example/lab',path:'fixtures/dot/a.txt',sha:pin,expected:'b'.repeat(64),kind:'hash_fixture',created:1,expires:5,dotUntil:3,attempts:1};
 await assert.rejects(()=>github({...e,DOT_LAB_PR_WRITE:'0'},api).publish(j),/PR sender disabled/);
 assert.equal(calls.length,0);
 const g=github(e,api);assert.equal(await g.publish(j),1);
 assert.equal(await g.fallback(j),'ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb');
 assert.equal(calls.filter(call=>call[0].endsWith('/access_tokens')).length,2);
});
