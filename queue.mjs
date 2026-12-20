import { digest } from './protocol.mjs';
import {archivePlan,openArchive,fence,isTerminal as terminal} from './archive.mjs';
import {ledger,reserve,settle} from './resource-policy.mjs';
const DAILY_MAX=4, LOCAL_MAX=8, QUEUE_MAX=96, WINDOW_MAX=300_000, IO_LEASE=25_000, WAIT=90_000, BACKOFF=12_000;
const day=n=>new Date(n).toISOString().slice(0,10);
const hex=(s,n)=>typeof s==='string'&&s.length===n&&/^[a-f0-9]+$/.test(s);
const MAX_FENCES=256; // lab safety cap; never evict exact replay fences
const caps={dotWakes:4,githubCalls:24,localMs:200000,actionsMs:60000,paidMicros:0};
const live=s=>['sending','waiting','retry','fallback'].includes(s);
const same=(a,b)=>a.id===b.id&&a.expected===b.expected;
const Err=(status,msg)=>Object.assign(new Error(msg),{status});
export class Queue {
 constructor(storage,io,repo,{restoreOnly=false,actions=false}={}){this.storage=storage;this.io=io;this.repo=repo;this.restoreOnly=restoreOnly;this.actions=actions;}
 async tx(f,now) {
  return this.storage.transaction(async t=>{
   const s=(await t.get('dot-outbox-v1'))??{jobs:{},active:null,enabled:false,day:'',attempts:0,localAttempts:0};
   s.resources??={localExecutions:0,dotAttempts:0,verified:0};
   if(!s.budget||s.day!==day(now)){s.day=day(now);s.attempts=0;s.localAttempts=0;s.budget=ledger(caps);}
   const v=await f(s,t); await t.put('dot-outbox-v1',s);
   if(this.restoreOnly){await t.deleteAlarm();return v;}
   const times=Object.values(s.jobs).filter(j=>!terminal(j.status)).map(j=>j.expires);
   if(s.active)times.push(s.jobs[s.active].due);
   else for(const j of Object.values(s.jobs))if(j.status==='queued')times.push(j.due);
   if(times.length)await t.setAlarm(Math.max(now+10,Math.min(...times)));else await t.deleteAlarm();
   return v;
  });
 }
 async policy(enabled,n){if(enabled&&this.restoreOnly)throw Err(409,'restore-only: emission locked');if(typeof enabled!=='boolean')throw Err(400,'bad policy');return this.tx(s=>{s.enabled=enabled;return {enabled};},n);}
 async enqueue(x,n) {
  if(!x||x.repo!==this.repo||x.kind!=='hash_fixture'||!hex(x.sha,40)||!hex(x.expected,64)
   ||typeof x.path!=='string'||!/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(x.path)
   ||!['critical','normal','low'].includes(x.priority)||!Number.isSafeInteger(x.ttlMs)||x.ttlMs<2_000||x.ttlMs>WINDOW_MAX)
   throw Err(400,'outside typed mission catalogue');
  const evidence=await digest(JSON.stringify([1,x.kind,x.repo,x.sha,x.path,x.expected]));
  return this.tx(async(s,t)=>{
   const old=s.jobs[evidence];if(old)return {id:old.id,status:old.status,reused:true,proof:old.proof??null};
   const archived=await t.get('fence:'+evidence);
   if(archived)return {id:evidence,status:archived.status,reused:true,archived:true,proof:archived.proof};
   if(this.restoreOnly)throw Err(503,'restore-only: admits no new work');
   if(Object.keys(s.jobs).length>=QUEUE_MAX)throw Err(429,'ledger full; archive explicitly');
   s.jobs[evidence]={id:evidence,repo:x.repo,sha:x.sha,path:x.path,expected:x.expected,kind:x.kind,priority:x.priority,created:n,expires:n+x.ttlMs,due:n,attempts:0,status:'queued',generation:0};
   return {id:evidence,status:'queued',reused:false};
  },n);
 }
 // Invoked only by the internal DO binding after a pinned V9 signature is verified.
 async admitV9(m,o,dot,n){
  if(!m||!o||typeof dot!=='boolean'||m.repo!==this.repo||!hex(m.id,64)||!(m.created<=n&&m.expires>m.dotUntil&&m.dotUntil>n))throw Err(400,'invalid admission');
  return this.tx(async(s,t)=>{
   const old=s.jobs[m.id];
   if(old){
    if(!old.v9Envelope||JSON.stringify(old.v9Envelope)!==JSON.stringify(o))throw Err(409,'evidence already reserved by another envelope');
    return {id:m.id,status:old.status,reused:true,proof:old.proof??null};
   }
   const f=await t.get('fence:'+m.id);
   if(f)return {id:m.id,status:f.status,reused:true,archived:true,proof:f.proof};
   if(this.restoreOnly||Object.keys(s.jobs).length>=QUEUE_MAX||s.active||Object.values(s.jobs).some(j=>!terminal(j.status)))throw Err(409,'lab concurrency refused');
   s.jobs[m.id]={id:m.id,repo:m.repo,sha:m.sha,path:m.path,expected:m.expected,kind:m.kind,priority:'critical',created:m.created,expires:m.expires,dotUntil:dot?m.dotUntil:n,due:n,attempts:0,status:'queued',generation:0,v9Envelope:o,forceLocal:!dot};
   if(dot)s.enabled=true;
   return {id:m.id,status:'queued',reused:false};
  },n);
 }
 async select(n){
  return this.tx(s=>{
   for(const j of Object.values(s.jobs))if(j.expires<=n&&!terminal(j.status)){j.status='expired';j.reason='deadline';if(s.active===j.id)s.active=null;}
   if(s.active){
    const j=s.jobs[s.active];if(j.due>n)return null;
    if(j.status==='fallback'){j.status='failed';j.reason='fallback interrupted';s.active=null;}
    else if(['sending','retry'].includes(j.status)&&j.attempts<2&&s.enabled&&s.attempts<DAILY_MAX&&n<j.dotUntil){j.status='queued';j.due=n;s.active=null;}
    else {j.status='queued';j.forceLocal=true;j.due=Math.max(n,j.dotUntil??n);s.active=null;}
   }
   const weight={critical:0,normal:1,low:2};
   const j=Object.values(s.jobs).filter(x=>x.status==='queued'&&x.due<=n).sort((a,b)=>Math.max(0,weight[a.priority]-Math.floor((n-a.created)/60_000))-Math.max(0,weight[b.priority]-Math.floor((n-b.created)/60_000))||a.created-b.created||(a.id<b.id?-1:1))[0];
   if(!j||this.restoreOnly)return null;
   const dispatch=s.enabled&&!j.forceLocal&&j.attempts<2&&s.attempts<DAILY_MAX&&j.expires-n>IO_LEASE+2_000&&(!j.dotUntil||n<j.dotUntil);
   if(!dispatch&&j.dotUntil>n){j.forceLocal=true;j.due=j.dotUntil;return null;}
   if(!dispatch&&s.localAttempts>=LOCAL_MAX){j.status='failed';j.reason='local daily budget exhausted';return null;}
   const budgetKey=j.id+':'+(j.generation+1);
   const estimate=dispatch?(this.actions?{dotWakes:1,githubCalls:3,actionsMs:60000}:{dotWakes:1,githubCalls:j.attempts?4:2}):{githubCalls:2,localMs:IO_LEASE};
   if(!reserve(s.budget,budgetKey,estimate)){j.status='failed';j.reason='global resource reservation refused';return null;}
   j.budgetKey=budgetKey;j.budgetDay=s.day;
   j.status=dispatch?'sending':'fallback';j.due=Math.min(j.expires,n+IO_LEASE);j.generation++;
   if(dispatch){s.attempts++;s.resources.dotAttempts++;j.attempts++;j.dotUntil??=Math.min(j.expires-IO_LEASE,n+(this.actions?180_000:WAIT));}else {s.localAttempts++;s.resources.localExecutions++;}
   s.active=j.id;return structuredClone(j);
  },n);
 }
 async tick(n=Date.now(),clock=()=>Date.now()){
  const j=await this.select(n);if(!j)return null;
  let result,err;try{result=j.status==='sending'?await this.io.publish(j):await this.io.fallback(j);}
  catch(e){err=e;}
  const end=clock();
  return this.tx(s=>{
   const x=s.jobs[j.id];if(x.generation!==j.generation||x.status!==j.status)return {status:x.status};
   if(j.budgetDay===s.day&&s.budget.attempts[j.budgetKey]?.state==='held'){
    // Wall time is a conservative bound, not provider CPU/token metering.
    settle(s.budget,j.budgetKey,j.status==='fallback'&&end>=n&&end-n<=IO_LEASE?{localMs:end-n}:{});
   }
   if(end>=x.expires){x.status='expired';x.reason='deadline';s.active=null;return {status:x.status};}
   if(j.status==='fallback'){
    x.status=!err&&result===x.expected?'done':'failed';x.reason=x.status==='done'?'local':'fallback failed or mismatch';
    if(x.status==='done'){x.proof={mode:'local',digest:result,at:end};s.resources.verified++;}s.active=null;
   } else if(!err){
    x.status='waiting';x.due=x.dotUntil;if(this.actions)x.actionsStaging=result;else x.outgoingComment=result;
   } else {
    if(!err.transient||x.attempts>=2)x.forceLocal=true;
    x.status=x.forceLocal?'waiting':'retry';x.due=x.forceLocal?Math.max(end,x.dotUntil):Math.min(x.dotUntil,end+BACKOFF);
   }
   return {status:x.status};
  },end);
 }
 async acceptReceipt(r,n) {
  if(!r||!hex(r.id,64)||!hex(r.sha,40)||!hex(r.digest,64)||!Number.isSafeInteger(r.comment)||r.comment<=0)throw Err(400,'bad receipt');
  return this.tx(async(s,t)=>{
   const j=s.jobs[r.id];if(!j){
    const archived=await t.get('fence:'+r.id);
    if(archived?.status==='done'&&r.sha===archived.sha&&r.digest===archived.expected)return {duplicate:true,proof:archived.proof};
    throw Err(404,'unknown mission');
   }
   if(r.sha!==j.sha||r.digest!==j.expected)throw Err(409,'receipt does not match immutable input');
   if(j.status==='done'&&same({id:r.id,expected:r.digest},j))return {duplicate:true,proof:j.proof};
   if(n>=j.dotUntil||!['sending','waiting','retry'].includes(j.status)||s.active!==j.id)throw Err(409,'no current reservation');
   j.status='done';s.resources.verified++;j.proof={mode:'dot',digest:r.digest,comment:r.comment,at:n};if(s.active===j.id)s.active=null;return {duplicate:false,proof:j.proof};
  },n);
 }
 async planArchive(){return {data:archivePlan((await this.snapshot()).jobs,this.repo)};}
 async installArchive({digest:ref,data},n,{restore=false}={}){
  if(restore&&!this.restoreOnly)throw Err(409,'restore requires an isolated restore-only instance');
  let records;try{records=await openArchive(ref,data,this.repo);}catch{throw Err(409,'invalid archive digest or records');}
  return this.tx(async(s,t)=>{
   if(await t.get('archive:'+ref))return {digest:ref,count:records.length,reused:true};
   let added=0;
   for(const j of records){
    const old=await t.get('fence:'+j.id);
    if(old){if(JSON.stringify({...old,archive:ref})!==JSON.stringify(fence(j,ref)))throw Err(409,'conflicting archive');continue;}
    const live=s.jobs[j.id];
    if((restore&&live)||(!restore&&(!live||JSON.stringify(live)!==JSON.stringify(j))))throw Err(409,'stale or conflicting archive plan');
    if((s.fenceCount??0)+added>=MAX_FENCES)throw Err(429,'archive fence capacity reached');
    await t.put('fence:'+j.id,fence(j,ref));added++;
    if(!restore)delete s.jobs[j.id];
   }
   s.fenceCount=(s.fenceCount??0)+added;
   await t.put('archive:'+ref,{count:records.length});
   return {digest:ref,count:records.length,reused:false};
  },n);
 }
 async snapshot(){
  const s=await this.storage.get('dot-outbox-v1');
  return {...(s??{jobs:{},enabled:false,attempts:0,resources:{localExecutions:0,dotAttempts:0,verified:0}}),resourcesLocked:this.restoreOnly};
 }
}
