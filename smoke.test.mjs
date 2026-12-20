import {test} from 'node:test';
import assert from 'node:assert/strict';
import w from './index.mjs';
test('clean deploy is inert and both inbound HTTP routes remain closed',async()=>{
 assert.deepEqual(await (await w.fetch(new Request('https://c.test/healthz'),{})).json(),{service:'sentinela-dot-relay',enabled:false});
 for(const p of ['/github/events','/lab/arm','/enqueue'])assert.equal((await w.fetch(new Request('https://c.test'+p,{method:'POST'}),{})).status,404);
});
test('activation fails closed when scope is missing, mismatched, or same mailboxes',async()=>{
 const e={DOT_PUBLIC_ENABLE:'1',DOT_LAB_REPO:'example/lab',DOT_FIXTURE_REPO:'example/other',DOT_LAB_REPO_ID:'40',DOT_MAILBOX_PR:'1',DOT_RECEIPT_ISSUE:'2'};
 const req=new Request('https://c.test/healthz');
 assert.equal((await (await w.fetch(req,e)).json()).enabled,false);
 assert.equal((await (await w.fetch(req,{...e,DOT_FIXTURE_REPO:'example/lab',DOT_RECEIPT_ISSUE:'1'})).json()).enabled,false);
});
