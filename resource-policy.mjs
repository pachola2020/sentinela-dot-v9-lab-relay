export const axes=Object.freeze(['openaiShared','dotWakes','claudeRuns','geminiCalls','githubCalls','actionsMs','localMs','storageBytes','paidMicros']);
const int=n=>Number.isSafeInteger(n)&&n>=0;
const key=s=>typeof s==='string'&&/^[a-zA-Z0-9][\w:.-]{0,127}$/.test(s)&&!Object.hasOwn(Object.prototype,s);
function vector(v){
 if(!v||typeof v!=='object'||Array.isArray(v)||Object.entries(v).some(([k,n])=>!axes.includes(k)||!int(n)))throw Error('invalid resource vector');
 return v;
}
export function ledger(limit){
 vector(limit);
 return {limit:{...limit},used:{},held:{},attempts:{}};
}
export function reserve(b,id,work,audit={}){
 if(!key(id))throw Error('invalid attempt id');
 vector(work);vector(audit);
 if(Object.hasOwn(b.attempts,id))return false;
 const cap={};
 for(const k of axes){
  const n=(work[k]??0)+(audit[k]??0);
  if(!n)continue;
  if(!int(n)||(b.used[k]??0)+(b.held[k]??0)+n>(b.limit[k]??0))return false;
  cap[k]=n;
 }
 if(!Object.keys(cap).length)throw Error('empty reservation');
 b.attempts[id]={state:'held',cap};
 for(const [k,n] of Object.entries(cap))b.held[k]=(b.held[k]??0)+n;
 return true;
}
export function settle(b,id,observed){
 vector(observed);
 if(!key(id))throw Error('invalid attempt id');
 const a=b.attempts[id];
 if(!a||a.state!=='held')throw Error('no live reservation');
 if(Object.entries(observed).some(([k,n])=>n>(a.cap[k]??0)))throw Error('resource overrun; halt and investigate');
 for(const [k,n] of Object.entries(a.cap)){
  b.held[k]-=n;
  b.used[k]=(b.used[k]??0)+(observed[k]??n);
 }
 a.state='closed';
 a.observed={...observed}; // absent means charged at reservation, never measured
}
export function learn(records,kind,policy){
 const by=new Map(), seen=new Set();
 for(const r of records){
  if(r.kind!==kind||r.policy!==policy||!key(r.attempt)||!key(r.provider)||!key(r.producer)||!key(r.verifiedBy)||r.verifiedBy===r.producer||r.verifiedBy===r.provider||!int(r.resource)||!r.resource||!['correct','wrong','error'].includes(r.status)||seen.has(r.attempt))continue;
  seen.add(r.attempt);
  const s=by.get(r.provider)??{provider:r.provider,samples:0,correct:0,resource:0,score:0,eligible:false};
  s.samples++;s.correct+=Number(r.status==='correct');s.resource+=r.resource;by.set(r.provider,s);
 }
 for(const s of by.values()){s.score=s.correct/s.resource;s.eligible=s.samples>=3&&s.correct/s.samples>=2/3;}
 return [...by.values()].sort((a,b)=>Number(b.eligible)-Number(a.eligible)||b.score-a.score||a.provider.localeCompare(b.provider));
}
export function promotion({proofs,holdoutPass,regressions,privateData,approved}){
 return int(proofs)&&proofs>=3&&holdoutPass===true&&regressions===0&&privateData===false&&approved===true;
}
