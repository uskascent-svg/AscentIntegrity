import {useCallback,useEffect,useState} from 'react';
import {ArrowLeftRight,CheckCircle2,Clock3,ShieldCheck,History,UserRound,Download} from 'lucide-react';
import {api,type Evidence} from './api';

type CustodyEvent={
  sequence:number;action:string;actor_id:string;from_custodian_id:string|null;
  to_custodian_id:string|null;reason:string;detail:Record<string,unknown>;
  previous_hash:string;event_hash:string;created_at:string;
};
type CustodyHistory={
  evidence_id:string;current_custodian_id:string;
  chain_integrity:{valid:boolean;checked_events:number;head_hash:string;reason:string|null;failed_sequence?:number};
  events:CustodyEvent[];
};
type IncomingTransfer={
  transfer_id:string;evidence_id:string;from_user_id:string;to_user_id:string;
  reason:string;status:string;created_at:string;
};

export default function CustodyPanel({token,selected,onError,onNotice,onChanged}:{
  token:string;selected:Evidence|null;onError:(message:string)=>void;
  onNotice:(message:string)=>void;onChanged:()=>void;
}){
  const [history,setHistory]=useState<CustodyHistory|null>(null);
  const [incoming,setIncoming]=useState<IncomingTransfer[]>([]);
  const [recipient,setRecipient]=useState('');
  const [reason,setReason]=useState('');
  const [busy,setBusy]=useState(false);

  const refresh=useCallback(async()=>{
    if(!token)return;
    try{
      const queue=await api<IncomingTransfer[]>('/api/v1/custody/transfers/incoming',token);
      setIncoming(queue);
      if(selected){
        const h=await api<CustodyHistory>(`/api/v1/evidence/${selected.id}/custody`,token);
        setHistory(h);
      }else setHistory(null);
    }catch(e){onError((e as Error).message)}
  },[token,selected?.id,onError]);

  useEffect(()=>{void refresh()},[refresh]);

  async function requestTransfer(e:React.FormEvent){
    e.preventDefault();if(!selected)return;
    setBusy(true);onError('');
    try{
      const result=await api<{status:string;transfer_id:string}>(
        `/api/v1/evidence/${selected.id}/custody/transfers`,token,
        {method:'POST',headers:{'Content-Type':'application/json'},
         body:JSON.stringify({to_user_id:recipient.trim(),reason:reason.trim()})}
      );
      onNotice('Transfer request created. Custody remains with you until the recipient accepts.');
      setRecipient('');setReason('');await refresh();
    }catch(e){onError((e as Error).message)}
    finally{setBusy(false)}
  }

  async function exportCheckpoint(){
    if(!selected)return;
    setBusy(true);onError('');
    try{
      const envelope=await api<Record<string,unknown>>(
        `/api/v1/evidence/${selected.id}/custody/export`,token
      );
      const blob=new Blob([JSON.stringify(envelope,null,2)],{type:'application/json'});
      const url=URL.createObjectURL(blob);
      const link=document.createElement('a');
      link.href=url;link.download=`ascentintegrity-custody-${selected.id}.json`;
      document.body.appendChild(link);link.click();link.remove();
      URL.revokeObjectURL(url);
      onNotice('Signed custody checkpoint exported. Verify it offline with a separately pinned public key.');
      await refresh();
    }catch(e){onError((e as Error).message)}
    finally{setBusy(false)}
  }

  async function resolveTransfer(item:IncomingTransfer,decision:'accept'|'decline'){
    setBusy(true);onError('');
    try{
      await api(`/api/v1/evidence/${item.evidence_id}/custody/transfers/${item.transfer_id}/${decision}`,token,{method:'POST'});
      onNotice(decision==='accept'?'Custody accepted. You are now the current custodian.':'Transfer declined. Existing custody is unchanged.');
      await refresh();onChanged();
    }catch(e){onError((e as Error).message)}
    finally{setBusy(false)}
  }

  return <section className="panel custody-panel">
    <div className="panel-head"><div><h3>Chain of custody</h3><p>Authenticated handoffs and independently recomputable event hashes.</p></div><History/></div>
    {incoming.length>0&&<div className="incoming-list">
      <div className="subhead"><b>Incoming transfer requests</b><span>{incoming.length} pending</span></div>
      {incoming.map(item=><div className="transfer-row" key={item.transfer_id}>
        <div><b>Evidence {item.evidence_id.slice(0,8)}…</b><small>From {item.from_user_id}</small><small>{item.reason}</small></div>
        <div className="transfer-actions">
          <button className="small-button" disabled={busy} onClick={()=>void resolveTransfer(item,'accept')}><CheckCircle2 size={13}/>Accept</button>
          <button className="small-button muted-button" disabled={busy} onClick={()=>void resolveTransfer(item,'decline')}>Decline</button>
        </div>
      </div>)}
    </div>}
    {selected?<>
      <div className="custody-summary">
        <div><span>Selected evidence</span><b>{selected.filename}</b></div>
        <div><span>Current custodian</span><b className="mono">{history?.current_custodian_id??'Loading…'}</b></div>
        <div><span>Journal integrity</span><b className={history?.chain_integrity.valid?'good':'bad'}>{history?history.chain_integrity.valid?'VALID':'TAMPER DETECTED':'Checking…'}</b></div>
      </div>
      <div className="checkpoint-actions">
        <button className="secondary" disabled={busy||!history?.chain_integrity.valid} onClick={()=>void exportCheckpoint()}>
          <Download size={14}/>{busy?'Preparing…':'Export signed checkpoint'}
        </button>
      </div>
      <form className="transfer-form" onSubmit={requestTransfer}>
        <div className="subhead"><b>Request custody transfer</b><span>Recipient must accept</span></div>
        <label>Recipient user ID<input value={recipient} onChange={e=>setRecipient(e.target.value)} minLength={36} maxLength={36} placeholder="Registered user UUID" required/></label>
        <label>Reason for transfer<input value={reason} onChange={e=>setReason(e.target.value)} minLength={5} maxLength={1000} placeholder="e.g. Handover to forensic reviewer" required/></label>
        <button className="secondary" disabled={busy}><ArrowLeftRight size={14}/>{busy?'Processing…':'Request transfer'}</button>
      </form>
      <div className="subhead journal-heading"><b>Evidence event journal</b><span>{history?.events.length??0} events</span></div>
      {!history?.events.length?<div className="empty"><Clock3/><b>Journal is loading or empty</b></div>:<div className="journal-list">
        {history.events.map(event=><div className="journal-event" key={event.event_hash}>
          <div className="event-marker">{event.sequence}</div>
          <div className="event-body">
            <div className="event-title"><b>{event.action.replaceAll('_',' ')}</b><time>{new Date(event.created_at).toLocaleString()}</time></div>
            <small>Actor: {event.actor_id}</small>
            {event.from_custodian_id&&<small>From: {event.from_custodian_id}</small>}
            {event.to_custodian_id&&<small>To: {event.to_custodian_id}</small>}
            {event.reason&&<small>Reason: {event.reason}</small>}
            <code title={event.event_hash}>SHA-256: {event.event_hash}</code>
          </div>
        </div>)}
      </div>}
      <div className="chain-foot"><ShieldCheck size={14}/><span>Chain head: {history?.chain_integrity.head_hash?.slice(0,24)??'—'}…</span></div>
    </>:<div className="empty"><UserRound/><b>Select evidence to inspect custody</b><span>Use Verify in the evidence register to select a record.</span></div>}
  </section>;
}
