import {digest,encode} from './protocol.mjs';
export const isTerminal=s=>['done','failed','expired'].includes(s);
const hex=(x,n)=>typeof x==='string'&&x.length===n&&/^[a-f0-9]+$/.test(x);
const LIMIT=12*1024;
const isInteger=n=>Number.isSafeInteger(n)&&n>=0;
export function archivePlan(jobs,repo){
 const records=Object.values(jobs).filter(j=>isTerminal(j.status)).sort((a,b)=>a.id.localeCompare(b.id)).slice(0,8);
 return records.length?JSON.stringify({v:1,repo,records}):null;
}
export async function openArchive(ref,data,repo){
 if(!hex(ref,64)||typeof data!=='string'||encode(data).byteLength>LIMIT||await digest(data)!==ref)throw Error('archive digest or size mismatch');
 const x=JSON.parse(data);
 if(x.v!==1||x.repo!==repo||!Array.isArray(x.records)||x.records.length<1||x.records.length>8)throw Error('bad archive scope or batch');
 const seen=new Set();
 for(const j of x.records){
  if(j?.repo!==repo||j.kind!=='hash_fixture'||!hex(j.id,64)||seen.has(j.id)||!hex(j.sha,40)||!hex(j.expected,64)||
  !/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(j.path)||!isTerminal(j.status)||
  await digest(JSON.stringify([1,j.kind,j.repo,j.sha,j.path,j.expected]))!==j.id||
  (j.status==='done'&&(!j.proof||j.proof.digest!==j.expected||!['local','dot'].includes(j.proof.mode)||!isInteger(j.proof.at))))
   throw Error('invalid archive record');
  seen.add(j.id);
 }
 return x.records;
}
export function fence(j,archive){
 return {id:j.id,status:j.status,sha:j.sha,expected:j.expected,proof:j.proof??null,archive};
}
