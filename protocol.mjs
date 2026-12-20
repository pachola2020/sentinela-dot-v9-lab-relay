const utf=new TextEncoder(), dec=new TextDecoder();
export const encode=x=>utf.encode(x);
const toHex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export const digest=async x=>toHex(await crypto.subtle.digest('SHA-256',typeof x==='string'?encode(x):x));
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const raw=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
export function canon(x){
 if(Array.isArray(x))return '['+x.map(canon).join(',')+']';
 if(x&&typeof x==='object')return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}';
 return JSON.stringify(x);
}
export async function signMission(m,key,kid){
 const p=encode(canon(m));
 return {v:1,kid,payload:b64(p),signature:b64(await crypto.subtle.sign('Ed25519',key,p))};
}
export async function verifyMission(x,pins,bound,now){
 if(!x||x.v!==1||typeof x.kid!=='string'||!Object.hasOwn(pins,x.kid)||typeof x.payload!=='string'||x.payload.length>4096||typeof x.signature!=='string'||x.signature.length!==86)throw Error('invalid envelope');
 const p=raw(x.payload);
 if(!await crypto.subtle.verify('Ed25519',pins[x.kid],raw(x.signature),p))throw Error('invalid signature');
 const m=JSON.parse(dec.decode(p));
 if(canon(m)!==dec.decode(p)||m.v!==1||m.to!=='dot'||m.kind!=='hash_fixture'||m.mailboxRepo!==bound.mailboxRepo||m.pr!==bound.pr||m.repo!==bound.repo||!/^fixtures\/dot\/[a-z0-9][a-z0-9-]{0,60}\.txt$/.test(m.path??'')||!/^[a-f0-9]{40}$/.test(m.sha??'')||!/^[a-f0-9]{64}$/.test(m.expected??'')||!Number.isSafeInteger(m.created)||!Number.isSafeInteger(m.dotUntil)||!Number.isSafeInteger(m.expires)||m.dotUntil>m.expires||m.expires-m.created>300_000||now<m.created-5_000||now>=m.dotUntil||m.maxLocalSeconds!==300)throw Error('mission outside scope or window');
 if(m.id!==await digest(JSON.stringify([1,m.kind,m.repo,m.sha,m.path,m.expected])))throw Error('mission identity mismatch');
 return m;
}
export const wrap=(tag,o)=>tag+'\n'+JSON.stringify(o);
export function unwrap(tag,body){if(typeof body!=='string'||body.length>8192||!body.startsWith(tag+'\n'))throw Error('wrong frame');return JSON.parse(body.slice(tag.length+1));}
export async function verifyWebhook(secret,header,bytes){
 if(typeof secret!=='string'||secret.length<32||!/^sha256=[a-f0-9]{64}$/.test(header??''))return false;
 const sig=Uint8Array.from(header.slice(7).match(/../g),h=>parseInt(h,16));
 const key=await crypto.subtle.importKey('raw',encode(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
 return crypto.subtle.verify('HMAC',key,sig,bytes);
}
// Handler for a native Dot wake. The adapters are deliberately narrow and the out-of-band pins
// are supplied by the operator, never accepted from the PR. Complete/claim must be write-once.
export async function handleDot(event,ctx){
 if(event.repo!==ctx.bound.mailboxRepo||event.pr!==ctx.bound.pr)return {skipped:'wrong PR'};
 const c=await ctx.getComment(event.comment);
 if(c.id!==event.comment||c.issue_url!==ctx.mailboxIssueURL||c.user?.login!==ctx.issuer.login||c.user?.type!==ctx.issuer.type||(c.performed_via_github_app?.slug??null)!==ctx.issuer.app)return {skipped:'wrong emitter'};
 const m=await verifyMission(unwrap('SENTINELA-DOT/1',c.body),ctx.pins,ctx.bound,ctx.now());
 const old=await ctx.receipt(m.id);
 if(old){if(!old.delivered)await sendReceipt(ctx,m,old.receipt);return {duplicate:true};}
 if(!await ctx.claim(m.id))return {duplicate:true};
 if(ctx.now()>=m.dotUntil)return {skipped:'expired after claim'};
 const input=await ctx.readPinned(m.repo,m.sha,m.path);if(input.byteLength>4096)throw Error('fixture too large');
 const hash=await digest(input);if(hash!==m.expected||ctx.now()>=m.dotUntil)throw Error('digest or deadline');
 const receipt={v:1,id:m.id,sha:m.sha,digest:hash};
 await ctx.complete(m.id,receipt);
 // Delivery is distinct from execution. On an uncertain POST, a result outbox can
 // resend the same receipt; Worker accepts it once. Do not run the fixture again.
 await sendReceipt(ctx,m,receipt);
 return {done:true,id:m.id};
}

async function sendReceipt(ctx,m,r){if(ctx.now()>=m.dotUntil||!await ctx.reserveReceiptSend(m.id,2))return; const sent=await ctx.postResult(wrap('SENTINELA-DOT-RECEIPT/1',r));await ctx.markDelivered(m.id,sent);}
