import {encode} from './protocol.mjs';
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const part=x=>b64(encode(JSON.stringify(x)));
export function appCredential({clientId,installationId,repoId,privateJwk,readContents=false,profile="legacy",network=(...args)=>globalThis.fetch(...args),clock=Date.now}){
 if(typeof clientId!=='string'||!clientId||!Number.isSafeInteger(installationId)||installationId<1||!Number.isSafeInteger(repoId)||repoId<1)throw Error('invalid App installation scope');
 if(!['legacy','lab-reader','lab-pr-sender'].includes(profile))throw Error('invalid App token profile');
 const permissions=profile==='lab-pr-sender'?{pull_requests:'write'}:
  profile==='lab-reader'?{issues:'read',pull_requests:'read',...(readContents?{contents:'read'}:{})}:
  readContents?{contents:'read',issues:'write',pull_requests:'read'}:{issues:'write'};
 let cached=null,inFlight=null;
 async function mint(){
  const sec=Math.floor(clock()/1000), data=part({alg:'RS256',typ:'JWT'})+'.'+part({iss:clientId,iat:sec-30,exp:sec+480});
  const key=await crypto.subtle.importKey('jwk',JSON.parse(privateJwk),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const jwt=data+'.'+b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,encode(data)));
  const r=await network('https://api.github.com/app/installations/'+installationId+'/access_tokens',{method:'POST',redirect:'manual',signal:AbortSignal.timeout(5000),headers:{authorization:'Bearer '+jwt,accept:'application/vnd.github+json','user-agent':'sentinela-dot-bridge','content-type':'application/json','x-github-api-version':'2022-11-28'},body:JSON.stringify({repository_ids:[repoId],permissions})});
  if(!r.ok)throw Object.assign(Error('GitHub App token HTTP '+r.status),{status:r.status,transient:r.status===429||r.status>=500});
  const z=await r.json(),expires=Date.parse(z.expires_at);
  if(typeof z.token!=='string'||!z.token||!Number.isFinite(expires)||expires<clock()+60_000)throw Error('invalid token expiry');
  cached={token:z.token,expires};return z.token;
 }
 return async ()=> {
  if(cached&&cached.expires>clock()+60_000)return cached.token;
  inFlight??=mint().finally(()=>{inFlight=null;});
  return inFlight;
 };
}
