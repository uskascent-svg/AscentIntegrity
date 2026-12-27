import hashlib, json, uuid
from pathlib import Path
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import select
from app.config import settings
from app.db import get_db
from app.models import User, UserRole, Evidence, EvidenceVersion, AuditEvent, BlockchainAnchor, CustodyEvent, CustodyTransfer
from app.security import hash_password, verify_password, create_access_token, get_current_user
from app.blockchain import configured as blockchain_configured, anchor_digest, verify_digest
from pydantic import BaseModel, EmailStr, Field
from app.custody import append_custody_event, verify_custody_chain
from app.custody_export import create_signed_checkpoint
app=FastAPI(title="AscentIntegrity API",version="0.1.0",description="Evidence integrity verification, not factual-truth certification.")
app.add_middleware(CORSMiddleware,allow_origins=[x.strip() for x in settings.cors_origins.split(",")],allow_credentials=True,allow_methods=["GET","POST","OPTIONS"],allow_headers=["Authorization","Content-Type"])
class RegisterIn(BaseModel):
    email: EmailStr
    password: str
class TransferIn(BaseModel):
    to_user_id: str = Field(min_length=36, max_length=36)
    reason: str = Field(min_length=5, max_length=1000)
def record(db,actor,action,kind,rid,detail=None):
    db.add(AuditEvent(actor_id=actor,action=action,resource_type=kind,resource_id=rid,detail=json.dumps(detail or {},sort_keys=True)))
@app.get("/health")
def health(): return {"status":"ok","service":"ascentintegrity-api"}
@app.post("/api/v1/auth/register",status_code=201)
def register(payload:RegisterIn,db:Session=Depends(get_db)):
    if settings.app_env!="development" or not settings.allow_dev_registration: raise HTTPException(403,"Development registration disabled")
    if db.scalar(select(User).where(User.email==payload.email.lower())): raise HTTPException(409,"Email already registered")
    try: u=User(email=payload.email.lower(),password_hash=hash_password(payload.password),role=UserRole.analyst)
    except ValueError as e: raise HTTPException(422,str(e))
    db.add(u);db.flush();record(db,u.id,"user.registered","user",u.id);db.commit()
    return {"id":u.id,"email":u.email,"role":u.role.value}
@app.post("/api/v1/auth/token")
def token(form:OAuth2PasswordRequestForm=Depends(),db:Session=Depends(get_db)):
    u=db.scalar(select(User).where(User.email==form.username.lower()))
    if not u or not verify_password(form.password,u.password_hash) or not u.is_active: raise HTTPException(401,"Incorrect email or password")
    return {"access_token":create_access_token(u.id),"token_type":"bearer"}
@app.get("/api/v1/auth/me")
def me(user:User=Depends(get_current_user)): return {"id":user.id,"email":user.email,"role":user.role.value}
@app.post("/api/v1/evidence",status_code=201)
async def upload(case_reference:str=Form(...),file:UploadFile=File(...),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    case_reference=case_reference.strip()
    if not case_reference or len(case_reference)>100: raise HTTPException(422,"case_reference must be 1-100 characters")
    data=await file.read(settings.max_upload_bytes+1)
    if not data: raise HTTPException(422,"Empty files are not accepted")
    if len(data)>settings.max_upload_bytes: raise HTTPException(413,"Upload exceeds configured size limit")
    digest=hashlib.sha256(data).hexdigest();key=uuid.uuid4().hex
    root=Path(settings.storage_root).resolve();root.mkdir(parents=True,exist_ok=True)
    with (root/key).open("xb") as out: out.write(data)
    item=Evidence(case_reference=case_reference,filename=Path(file.filename or "evidence.bin").name[:255],media_type=(file.content_type or "application/octet-stream")[:150],byte_size=len(data),sha256=digest,storage_key=key,uploaded_by=user.id,current_custodian_id=user.id)
    db.add(item);db.flush()
    db.add(EvidenceVersion(evidence_id=item.id,version_number=1,sha256=digest,byte_size=len(data),storage_key=key,created_by=user.id))
    record(db,user.id,"evidence.ingested","evidence",item.id,{"sha256":digest,"byte_size":len(data)})
    append_custody_event(db,evidence_id=item.id,action="EVIDENCE_INGESTED",actor_id=user.id,to_custodian_id=user.id,detail={"sha256":digest,"byte_size":len(data),"filename":item.filename})
    db.commit();db.refresh(item)
    return evidence_out(item)
def evidence_out(i):
    return {"id":i.id,"case_reference":i.case_reference,"filename":i.filename,"media_type":i.media_type,"byte_size":i.byte_size,"sha256":i.sha256,"status":i.status,"created_at":i.created_at}
@app.get("/api/v1/evidence")
def list_evidence(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    query=select(Evidence).order_by(Evidence.created_at.desc()).limit(200)
    if user.role != UserRole.admin:
        query=query.where(Evidence.current_custodian_id==user.id)
    return [evidence_out(i) for i in db.scalars(query)]
def get_item(eid,db,user):
    item=db.get(Evidence,eid)
    # Evidence is private to its uploader. Only administrators can access
    # records across users. Return 404 for out-of-scope IDs to avoid disclosure.
    if not item or (user.role != UserRole.admin and item.current_custodian_id != user.id):
        raise HTTPException(404,"Evidence not found")
    return item
@app.get("/api/v1/evidence/{evidence_id}")
def get_evidence(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return evidence_out(get_item(evidence_id,db,user))
@app.post("/api/v1/evidence/{evidence_id}/anchor")
def anchor_evidence(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    item=get_item(evidence_id,db,user)
    if not blockchain_configured():
        raise HTTPException(503,"Blockchain is not configured. Set RPC URL, deployed contract address and signing key.")
    existing=db.scalar(select(BlockchainAnchor).where(BlockchainAnchor.evidence_id==item.id,BlockchainAnchor.status=="confirmed"))
    if existing:
        raise HTTPException(409,"This evidence already has a confirmed anchor; create a new evidence version to anchor a new digest.")
    try:
        tx_hash,block_number,confirmed=anchor_digest(item.id,item.sha256)
        if not confirmed: raise RuntimeError("On-chain read-back verification did not match")
    except Exception as exc:
        raise HTTPException(502,"Blockchain anchoring failed; no confirmed anchor was recorded.") from exc
    anchor=BlockchainAnchor(evidence_id=item.id,sha256=item.sha256,status="confirmed",tx_hash=tx_hash,block_number=block_number)
    db.add(anchor)
    record(db,user.id,"evidence.blockchain_anchored","evidence",item.id,{"tx_hash":tx_hash,"block_number":block_number,"sha256":item.sha256})
    append_custody_event(db,evidence_id=item.id,action="BLOCKCHAIN_ANCHORED",actor_id=user.id,from_custodian_id=item.current_custodian_id,to_custodian_id=item.current_custodian_id,detail={"tx_hash":tx_hash,"block_number":block_number,"sha256":item.sha256})
    db.commit()
    return {"evidence_id":item.id,"sha256":item.sha256,"status":"confirmed","tx_hash":tx_hash,"block_number":block_number,"statement":"The configured chain accepted this digest. This does not prove factual truth or lawful provenance."}
@app.post("/api/v1/evidence/{evidence_id}/verify")
def verify(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    item=get_item(evidence_id,db,user);path=Path(settings.storage_root).resolve()/item.storage_key
    observed=hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    integrity="VERIFIED" if observed==item.sha256 else "FAILED"
    anchor=db.scalar(select(BlockchainAnchor).where(BlockchainAnchor.evidence_id==item.id).order_by(BlockchainAnchor.created_at.desc()))
    chain="not_configured"
    if blockchain_configured() and anchor:
        try:
            chain="confirmed" if verify_digest(item.id,anchor.sha256) and anchor.sha256==item.sha256 else "failed"
        except Exception:
            chain="unavailable"
    cert="VERIFIED" if integrity=="VERIFIED" and chain=="confirmed" else ("FAILED" if integrity=="FAILED" or chain=="failed" else "INCOMPLETE")
    record(db,user.id,"evidence.verified","evidence",item.id,{"integrity":integrity,"blockchain":chain})
    append_custody_event(db,evidence_id=item.id,action="INTEGRITY_VERIFIED",actor_id=user.id,from_custodian_id=item.current_custodian_id,to_custodian_id=item.current_custodian_id,detail={"integrity":integrity,"blockchain":chain,"observed_sha256":observed})
    db.commit()
    return {"evidence_id":item.id,"recorded_sha256":item.sha256,"observed_sha256":observed,"integrity_status":integrity,"blockchain_status":chain,"certificate_status":cert,"statement":"Byte-level integrity checks do not establish factual truth, authorship, lawful collection, or admissibility."}
@app.get("/api/v1/evidence/{evidence_id}/certificate")
def certificate(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    item=get_item(evidence_id,db,user);path=Path(settings.storage_root).resolve()/item.storage_key
    observed=hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    anchor=db.scalar(select(BlockchainAnchor).where(BlockchainAnchor.evidence_id==item.id).order_by(BlockchainAnchor.created_at.desc()))
    chain="not_configured"
    if blockchain_configured() and anchor:
        try:
            chain="confirmed" if verify_digest(item.id,anchor.sha256) and anchor.sha256==item.sha256 else "failed"
        except Exception:
            chain="unavailable"
    if observed!=item.sha256: raise HTTPException(409,"Certificate unavailable: integrity verification failed")
    if chain!="confirmed": raise HTTPException(409,f"Certificate unavailable: blockchain verification status is {chain}")
    now=datetime.now(timezone.utc);cid=str(uuid.uuid4())
    record(db,user.id,"certificate.issued","evidence",item.id,{"sha256":item.sha256})
    append_custody_event(db,evidence_id=item.id,action="CERTIFICATE_ISSUED",actor_id=user.id,from_custodian_id=item.current_custodian_id,to_custodian_id=item.current_custodian_id,detail={"sha256":item.sha256,"certificate_id":cid})
    db.commit()
    return {"certificate_id":cid,"evidence_id":item.id,"sha256":item.sha256,"issued_at":now,"status":"VERIFIED","statement":"Integrity checks passed for this evidence version at issuance time. This is not factual-truth certification.","checks":{"sha256":"passed","stored_object":"matched","blockchain_anchor":"confirmed"}}


@app.get("/api/v1/custody/transfers/incoming")
def list_incoming_transfers(db: Session = Depends(get_db),
                            user: User = Depends(get_current_user)):
    transfers = db.scalars(select(CustodyTransfer).where(
        CustodyTransfer.to_user_id == user.id,
        CustodyTransfer.status == "pending"
    ).order_by(CustodyTransfer.created_at.asc()).limit(100))
    return [{"transfer_id":t.id,"evidence_id":t.evidence_id,
             "from_user_id":t.from_user_id,"to_user_id":t.to_user_id,
             "reason":t.reason,"status":t.status,"created_at":t.created_at}
            for t in transfers]

@app.post("/api/v1/evidence/{evidence_id}/custody/transfers", status_code=201)
def request_custody_transfer(evidence_id: str, payload: TransferIn,
                             db: Session = Depends(get_db),
                             user: User = Depends(get_current_user)):
    item = db.scalar(select(Evidence).where(Evidence.id == evidence_id).with_for_update())
    if not item or (user.role != UserRole.admin and item.current_custodian_id != user.id):
        raise HTTPException(404, "Evidence not found")
    if payload.to_user_id == user.id:
        raise HTTPException(422, "A transfer recipient must be a different user")
    recipient = db.get(User, payload.to_user_id)
    if not recipient or not recipient.is_active:
        raise HTTPException(404, "Active recipient not found")
    pending = db.scalar(select(CustodyTransfer).where(
        CustodyTransfer.evidence_id == item.id,
        CustodyTransfer.status == "pending"))
    if pending:
        raise HTTPException(409, "A custody transfer is already pending")
    transfer = CustodyTransfer(
        evidence_id=item.id, from_user_id=item.current_custodian_id,
        to_user_id=recipient.id, requested_by=user.id,
        reason=payload.reason.strip(), status="pending")
    db.add(transfer)
    db.flush()
    record(db,user.id,"custody.transfer_requested","evidence",item.id,
           {"transfer_id":transfer.id,"to_user_id":recipient.id,"reason":payload.reason.strip()})
    append_custody_event(db,evidence_id=item.id,action="TRANSFER_REQUESTED",
        actor_id=user.id,from_custodian_id=item.current_custodian_id,
        to_custodian_id=recipient.id,reason=payload.reason.strip(),
        detail={"transfer_id":transfer.id,"status":"pending"})
    db.commit()
    return {"transfer_id":transfer.id,"evidence_id":item.id,"from_user_id":transfer.from_user_id,
            "to_user_id":transfer.to_user_id,"status":"pending",
            "message":"Custody remains with the current holder until the recipient accepts."}


@app.post("/api/v1/evidence/{evidence_id}/custody/transfers/{transfer_id}/accept")
def accept_custody_transfer(evidence_id: str, transfer_id: str,
                            db: Session = Depends(get_db),
                            user: User = Depends(get_current_user)):
    item = db.scalar(select(Evidence).where(Evidence.id == evidence_id).with_for_update())
    if not item:
        raise HTTPException(404,"Evidence not found")
    transfer = db.get(CustodyTransfer,transfer_id)
    if not transfer or transfer.evidence_id != item.id or transfer.status != "pending":
        raise HTTPException(404,"Pending transfer not found")
    if transfer.to_user_id != user.id:
        raise HTTPException(403,"Only the designated recipient can accept custody")
    if item.current_custodian_id != transfer.from_user_id:
        raise HTTPException(409,"Custody changed; this transfer is no longer valid")
    transfer.status="accepted"
    transfer.resolved_at=datetime.now(timezone.utc)
    item.current_custodian_id=user.id
    record(db,user.id,"custody.transfer_accepted","evidence",item.id,
           {"transfer_id":transfer.id,"from_user_id":transfer.from_user_id,"to_user_id":user.id})
    append_custody_event(db,evidence_id=item.id,action="TRANSFER_ACCEPTED",
        actor_id=user.id,from_custodian_id=transfer.from_user_id,
        to_custodian_id=user.id,reason=transfer.reason,
        detail={"transfer_id":transfer.id,"status":"accepted"})
    db.commit()
    return {"transfer_id":transfer.id,"evidence_id":item.id,"status":"accepted",
            "current_custodian_id":user.id,"custody_transferred":True}


@app.post("/api/v1/evidence/{evidence_id}/custody/transfers/{transfer_id}/decline")
def decline_custody_transfer(evidence_id: str, transfer_id: str,
                             db: Session = Depends(get_db),
                             user: User = Depends(get_current_user)):
    item = db.scalar(select(Evidence).where(Evidence.id == evidence_id).with_for_update())
    if not item:
        raise HTTPException(404,"Evidence not found")
    transfer = db.get(CustodyTransfer,transfer_id)
    if not transfer or transfer.evidence_id != item.id or transfer.status != "pending":
        raise HTTPException(404,"Pending transfer not found")
    if transfer.to_user_id != user.id:
        raise HTTPException(403,"Only the designated recipient can decline custody")
    transfer.status="declined"
    transfer.resolved_at=datetime.now(timezone.utc)
    record(db,user.id,"custody.transfer_declined","evidence",item.id,
           {"transfer_id":transfer.id,"from_user_id":transfer.from_user_id})
    append_custody_event(db,evidence_id=item.id,action="TRANSFER_DECLINED",
        actor_id=user.id,from_custodian_id=transfer.from_user_id,
        to_custodian_id=transfer.to_user_id,reason=transfer.reason,
        detail={"transfer_id":transfer.id,"status":"declined"})
    db.commit()
    return {"transfer_id":transfer.id,"evidence_id":item.id,"status":"declined",
            "current_custodian_id":item.current_custodian_id,"custody_transferred":False}


@app.get("/api/v1/evidence/{evidence_id}/custody")
def get_custody_history(evidence_id: str, db: Session = Depends(get_db),
                        user: User = Depends(get_current_user)):
    item = get_item(evidence_id,db,user)
    events = list(db.scalars(select(CustodyEvent).where(
        CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.sequence_number.asc())))
    integrity = verify_custody_chain(events)
    return {"evidence_id":item.id,"current_custodian_id":item.current_custodian_id,
            "chain_integrity":integrity,
            "events":[{"sequence":e.sequence_number,"action":e.action,"actor_id":e.actor_id,
                       "from_custodian_id":e.from_custodian_id,"to_custodian_id":e.to_custodian_id,
                       "reason":e.reason,"detail":json.loads(e.detail),"previous_hash":e.previous_hash,
                       "event_hash":e.event_hash,"created_at":e.created_at}
                      for e in events]}


@app.post("/api/v1/evidence/{evidence_id}/custody/verify")
def verify_custody_history(evidence_id: str, db: Session = Depends(get_db),
                           user: User = Depends(get_current_user)):
    item = get_item(evidence_id,db,user)
    events = list(db.scalars(select(CustodyEvent).where(
        CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.sequence_number.asc())))
    result = verify_custody_chain(events)
    record(db,user.id,"custody.chain_verified","evidence",item.id,result)
    append_custody_event(db,evidence_id=item.id,action="CUSTODY_CHAIN_VERIFIED",actor_id=user.id,from_custodian_id=item.current_custodian_id,to_custodian_id=item.current_custodian_id,detail=result)
    db.commit()
    return {"evidence_id":item.id,**result,
            "statement":"This verifies the event hash chain against records currently stored. It does not prevent a privileged database operator from rewriting the entire chain; independent checkpoints or WORM storage are required for that threat."}


@app.get("/api/v1/evidence/{evidence_id}/custody/export")
def export_signed_custody_checkpoint(evidence_id: str, db: Session = Depends(get_db),
                                     user: User = Depends(get_current_user)):
    item = get_item(evidence_id, db, user)
    if not settings.custody_signing_private_key:
        raise HTTPException(503, "Signed custody export is not configured. Set CUSTODY_SIGNING_PRIVATE_KEY in the secret manager.")
    # The export itself is journaled before the signed snapshot is assembled.
    append_custody_event(
        db, evidence_id=item.id, action="CUSTODY_EXPORT_CREATED",
        actor_id=user.id, from_custodian_id=item.current_custodian_id,
        to_custodian_id=item.current_custodian_id,
        detail={"format": "ascentintegrity-custody-checkpoint-v1"},
    )
    events = list(db.scalars(select(CustodyEvent).where(
        CustodyEvent.evidence_id == item.id
    ).order_by(CustodyEvent.sequence_number.asc())))
    integrity = verify_custody_chain(events)
    if not integrity["valid"]:
        db.rollback()
        raise HTTPException(409, "Cannot export a custody checkpoint: the stored chain is invalid.")
    manifest = {
        "format": "ascentintegrity-custody-checkpoint-v1",
        "evidence_id": item.id,
        "case_reference": item.case_reference,
        "evidence_sha256": item.sha256,
        "current_custodian_id": item.current_custodian_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "event_count": len(events),
        "head_hash": integrity["head_hash"],
        "events": [
            {
                "sequence_number": event.sequence_number,
                "action": event.action,
                "actor_id": event.actor_id,
                "from_custodian_id": event.from_custodian_id,
                "to_custodian_id": event.to_custodian_id,
                "reason": event.reason,
                "detail": json.loads(event.detail),
                "previous_hash": event.previous_hash,
                "event_hash": event.event_hash,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ],
    }
    try:
        envelope = create_signed_checkpoint(manifest, settings.custody_signing_private_key)
    except (ValueError, TypeError):
        db.rollback()
        raise HTTPException(500, "Custody signing key is invalid; no checkpoint was exported.")
    record(db, user.id, "custody.checkpoint_signed", "evidence", item.id,
           {"key_id": envelope["key_id"], "head_hash": integrity["head_hash"],
            "event_count": len(events)})
    db.commit()
    return envelope


@app.get("/api/v1/audit")
def audit(limit:int=100,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    if user.role not in (UserRole.admin,UserRole.analyst): raise HTTPException(403,"Insufficient role")
    query=select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(max(1,min(limit,500)))
    if user.role != UserRole.admin:
        query=query.where(AuditEvent.actor_id==user.id)
    return [{"id":e.id,"actor_id":e.actor_id,"action":e.action,"resource_type":e.resource_type,"resource_id":e.resource_id,"detail":e.detail,"created_at":e.created_at} for e in db.scalars(query)]
