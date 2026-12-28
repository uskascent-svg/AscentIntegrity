import {useEffect,useState} from 'react';
import {FileBadge,Download,Copy,ShieldCheck,RefreshCw,Ban} from 'lucide-react';
import {api,API_BASE,type Evidence} from './api';

type Certificate={payload:{certificate_id:string;sha256:string;issued_at:string;statement:string;blockchain?:{status:string}};signature:string;signature_algorithm:string;signing_key_id:string;public_key_pem:string;signature_valid:boolean;revocation:{status:string;revoked_at:string|null;reason:string|null}};
type PublicResult={status:string;signature_valid:boolean;stored_document_integrity:string;blockchain_status:string;submitted_document_match:boolean|null;statement:string};

export default function CertificatePanel({token,selected,onError,onNotice}:{token:string;selected:Evidence|null;onError:(message:string)=>void;onNotice:(message:string)=>void}){
 const [certificate,setCertificate]=useState<Certificate|null>(null);
 const [busy,setBusy]=useState(false);
 const [publicResult,setPublicResult]=useState<PublicResult|null>(null);
 const [publicBusy,setPublicBusy]=useState(false);
 useEffect(()=>{
  let active=true;
  setCertificate(null);setPublicResult(null);
  if(!selected)return;
  api<Certificate>(`/api/v1/evidence/${selected.id}/certificate`,token)
   .then(value=>{if(active)setCertificate(value)})
   .catch(error=>{if(active && !String((error as Error).message).includes('404'))onError((error as Error).message)});
  return ()=>{active=false};
 },[selected?.id,token,onError]);
 async function issue(){if(!selected)return;setBusy(true);onError('');try{const value=await api<Certificate>(`/api/v1/evidence/${selected.id}/certificate`,token,{method:'POST'});setCertificate(value);onNotice('Ed25519 integrity certificate issued and self-verified.')}catch(e){onError((e as Error).message)}finally{setBusy(false)}}
 async function revoke(){if(!certificate||!window.confirm('Revoke this integrity certificate?'))return;const reason=window.prompt('Reason for revocation (required):');if(!reason?.trim())return;setBusy(true);onError('');try{const value=await api<Certificate>(`/api/v1/certificates/${certificate.payload.certificate_id}/revoke`,token,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({reason})});setCertificate(value);onNotice('Certificate revocation recorded.')}catch(e){onError((e as Error).message)}finally{setBusy(false)}}
 async function verifyPublic(){if(!certificate)return;setPublicBusy(true);onError('');try{const response=await fetch(`${API_BASE}/api/v1/public/certificates/${certificate.payload.certificate_id}/verify`,{method:'POST'});const data=await response.json();if(!response.ok)throw new Error(data.detail??'Public verification failed');setPublicResult(data as PublicResult)}catch(e){onError((e as Error).message)}finally{setPublicBusy(false)}}
 function download(){if(!certificate)return;const blob=new Blob([JSON.stringify(certificate,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=`ascentintegrity-${certificate.payload.certificate_id}.json`;a.click();URL.revokeObjectURL(url)}
 async function copy(){if(!certificate)return;const url=`${API_BASE}/api/v1/public/certificates/${certificate.payload.certificate_id}`;try{await navigator.clipboard.writeText(url);onNotice('Public certificate URL copied. Use the Public verify action to re-check its signature and stored evidence.')}catch{onError('Clipboard unavailable; certificate ID: '+certificate.payload.certificate_id)}}
 return <section className="panel register"><div className="panel-head"><div><h3>Signed integrity certificate</h3><p>Ed25519-signed, persistent and independently verifiable without blockchain or AWS.</p></div><FileBadge/></div>
  {!selected?<div className="empty"><FileBadge/><b>Select an evidence record</b><span>Choose a record in the evidence register to issue or inspect its certificate.</span></div>:!certificate?<div className="stack"><p className="hint">Selected: {selected.filename}. Certificate issuance first re-hashes the stored evidence and refuses to sign if it has changed.</p><button className="primary" disabled={busy} onClick={()=>void issue()}>{busy?'Signing…':'Issue Ed25519 certificate'}</button></div>:<div className="stack"><b className={certificate.signature_valid?'good':'bad'}>{certificate.signature_valid?'Signature valid':'Signature invalid'}</b><dl><dt>Certificate ID</dt><dd><code>{certificate.payload.certificate_id}</code></dd><dt>Evidence SHA-256</dt><dd><code>{certificate.payload.sha256}</code></dd><dt>Issued</dt><dd>{new Date(certificate.payload.issued_at).toLocaleString()}</dd><dt>Signing key</dt><dd>{certificate.signing_key_id}</dd><dt>Blockchain</dt><dd>{certificate.payload.blockchain?.status??'not_configured'}</dd><dt>Status</dt><dd>{certificate.revocation.status}</dd></dl><p className="hint">{certificate.payload.statement} The included public key verifies the signature; issuer identity still requires independent trust in that key.</p><div className="action-row"><button className="secondary" onClick={download}><Download size={14}/>Download JSON</button><button className="secondary" onClick={copy}><Copy size={14}/>Copy ID</button><button className="secondary" disabled={busy||certificate.revocation.status==='REVOKED'} onClick={()=>void revoke()}><Ban size={14}/>Revoke</button><button className="secondary" disabled={publicBusy} onClick={()=>void verifyPublic()}><RefreshCw size={14}/>Public verify</button></div>{publicResult&&<div className="notice"><ShieldCheck size={16}/><div><b>Public verification: {publicResult.status}</b><p>Signature: {publicResult.signature_valid?'valid':'invalid'} · Stored evidence: {publicResult.stored_document_integrity} · Blockchain: {publicResult.blockchain_status}</p></div></div>}</div>}
 </section>
}
