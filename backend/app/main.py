import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import select, text
from app.config import settings
from app.db import get_db
from app.models import User, UserRole, Case, Evidence, EvidenceVersion, AuditEvent, BlockchainAnchor, CustodyEvent, CustodyTransfer, IntegrityCertificate
from app.security import hash_password, verify_password, needs_rehash, create_access_token, get_current_user
from app.blockchain import configured as blockchain_configured, anchor_digest, verify_digest
from pydantic import BaseModel, EmailStr, Field
from app.custody import append_custody_event, verify_custody_chain
from app.custody_export import create_signed_checkpoint
from app.certificates import sign_payload, verify_payload_signature
from sqlalchemy.exc import IntegrityError
from app.rate_limit import LoginRateLimiter
from app.audit import append_audit_event, verify_audit_ledger

app=FastAPI(title="AscentIntegrity API",version="0.2.0",description="Evidence integrity verification, not factual-truth certification.")
app.add_middleware(CORSMiddleware,allow_origins=[x.strip() for x in settings.cors_origins.split(",")],allow_credentials=True,allow_methods=["GET","POST","PATCH","OPTIONS"],allow_headers=["Authorization","Content-Type"])
login_limiter = LoginRateLimiter(settings.login_max_attempts, settings.login_window_seconds)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response
class RegisterIn(BaseModel):
    email: EmailStr
    password: str
class TransferIn(BaseModel):
    to_user_id: str = Field(min_length=36, max_length=36)
    reason: str = Field(min_length=5, max_length=1000)
class RevokeCertificateIn(BaseModel):
    reason: str
class CaseCreate(BaseModel):
    case_number: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    priority: str = Field(default="normal", pattern="^(low|normal|high|critical)$")
    assigned_to: str | None = Field(default=None, min_length=36, max_length=36)
class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: str | None = Field(default=None, pattern="^(open|in_review|closed|archived)$")
    priority: str | None = Field(default=None, pattern="^(low|normal|high|critical)$")
    assigned_to: str | None = Field(default=None, min_length=36, max_length=36)
def record(db,actor,action,kind,rid,detail=None):
    return append_audit_event(db, actor, action, kind, rid, detail)
@app.get("/health")
def health(): return {"status":"ok","service":"ascentintegrity-api"}
@app.get("/ready")
def ready(db:Session=Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(503, "Database is not ready") from exc
    return {"status":"ready","service":"ascentintegrity-api"}
@app.post("/api/v1/auth/register",status_code=201)
def register(payload:RegisterIn,db:Session=Depends(get_db)):
    if settings.app_env!="development" or not settings.allow_dev_registration: raise HTTPException(403,"Development registration disabled")
    if db.scalar(select(User).where(User.email==payload.email.lower())): raise HTTPException(409,"Email already registered")
    try: u=User(email=payload.email.lower(),password_hash=hash_password(payload.password),role=UserRole.analyst)
    except ValueError as e: raise HTTPException(422,str(e))
    db.add(u);db.flush();record(db,u.id,"user.registered","user",u.id);db.commit()
    return {"id":u.id,"email":u.email,"role":u.role.value}
@app.post("/api/v1/auth/token")
def token(request:Request, form:OAuth2PasswordRequestForm=Depends(),db:Session=Depends(get_db)):
    email = form.username.lower().strip()
    key = f"{request.client.host if request.client else 'unknown'}:{email}"
    if not login_limiter.allow(key):
        record(db, None, "auth.login_rate_limited", "user", None, {"email": email})
        db.commit()
        raise HTTPException(429, "Too many login attempts. Try again later.")
    u=db.scalar(select(User).where(User.email==email))
    if not u or not verify_password(form.password,u.password_hash) or not u.is_active:
        record(db, None, "auth.login_failed", "user", u.id if u else None, {"email": email})
        db.commit()
        raise HTTPException(401,"Incorrect email or password")
    login_limiter.clear(key)
    if needs_rehash(u.password_hash):
        u.password_hash = hash_password(form.password)
        record(db, u.id, "auth.password_rehashed", "user", u.id, {"algorithm": "argon2id"})
        db.commit()
    record(db, u.id, "auth.login_succeeded", "user", u.id, {"algorithm": "argon2id" if u.password_hash.startswith("$argon2") else "bcrypt"})
    db.commit()
    return {"access_token":create_access_token(u.id),"token_type":"bearer"}
@app.get("/api/v1/auth/me")
def me(user:User=Depends(get_current_user)): return {"id":user.id,"email":user.email,"role":user.role.value}
def case_out(item: Case) -> dict:
    return {"id": item.id, "case_number": item.case_number, "title": item.title,
            "description": item.description, "status": item.status, "priority": item.priority,
            "created_by": item.created_by, "assigned_to": item.assigned_to,
            "created_at": item.created_at, "updated_at": item.updated_at}
def can_access_case(item: Case, user: User) -> bool:
    return user.role == UserRole.admin or item.created_by == user.id or item.assigned_to == user.id
def get_case(case_id: str, db: Session, user: User) -> Case:
    item = db.get(Case, case_id)
    if not item or not can_access_case(item, user):
        raise HTTPException(404, "Case not found")
    return item
@app.post("/api/v1/cases", status_code=201)
def create_case(payload: CaseCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    require_writer(user)
    if payload.assigned_to:
        assignee = db.get(User, payload.assigned_to)
        if not assignee or not assignee.is_active:
            raise HTTPException(404, "Active assignee not found")
    item = Case(case_number=payload.case_number.strip(), title=payload.title.strip(),
                description=payload.description.strip(), priority=payload.priority,
                created_by=user.id, assigned_to=payload.assigned_to)
    if not item.case_number or not item.title:
        raise HTTPException(422, "Case number and title are required")
    db.add(item)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Case number already exists")
    record(db, user.id, "case.created", "case", item.id, {"case_number": item.case_number})
    db.commit(); db.refresh(item)
    return case_out(item)
@app.get("/api/v1/cases")
def list_cases(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = select(Case).order_by(Case.updated_at.desc()).limit(200)
    if user.role != UserRole.admin:
        query = query.where((Case.created_by == user.id) | (Case.assigned_to == user.id))
    return [case_out(item) for item in db.scalars(query)]
@app.patch("/api/v1/cases/{case_id}")
def update_case(case_id: str, payload: CaseUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    require_writer(user)
    item = get_case(case_id, db, user)
    if user.role != UserRole.admin and item.created_by != user.id:
        raise HTTPException(403, "Only the case owner or an administrator can update a case")
    if payload.assigned_to:
        assignee = db.get(User, payload.assigned_to)
        if not assignee or not assignee.is_active:
            raise HTTPException(404, "Active assignee not found")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(item, key, value.strip() if isinstance(value, str) else value)
    record(db, user.id, "case.updated", "case", item.id, payload.model_dump(exclude_unset=True))
    db.commit(); db.refresh(item)
    return case_out(item)
@app.post("/api/v1/evidence",status_code=201)
async def upload(case_reference:str=Form(""),case_id:str|None=Form(None),file:UploadFile=File(...),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    require_writer(user)
    case_reference=case_reference.strip()
    linked_case = get_case(case_id, db, user) if case_id else None
    if linked_case:
        case_reference = linked_case.case_number
    if not case_reference or len(case_reference)>100: raise HTTPException(422,"case_reference must be 1-100 characters")
    key=uuid.uuid4().hex
    root=Path(settings.storage_root).resolve();root.mkdir(parents=True,exist_ok=True)
    storage_path = root / key
    storage_created = False
    committed = False
    try:
        with storage_path.open("xb") as out:
            storage_created = True
            digest_hasher = hashlib.sha256()
            byte_size = 0
            while chunk := await file.read(1024 * 1024):
                byte_size += len(chunk)
                if byte_size > settings.max_upload_bytes:
                    raise HTTPException(413,"Upload exceeds configured size limit")
                digest_hasher.update(chunk)
                out.write(chunk)
        if byte_size == 0: raise HTTPException(422,"Empty files are not accepted")
        digest=digest_hasher.hexdigest()
        item=Evidence(case_reference=case_reference,case_id=linked_case.id if linked_case else None,filename=Path(file.filename or "evidence.bin").name[:255],media_type=(file.content_type or "application/octet-stream")[:150],byte_size=byte_size,sha256=digest,storage_key=key,uploaded_by=user.id,current_custodian_id=user.id)
        db.add(item);db.flush()
        db.add(EvidenceVersion(evidence_id=item.id,version_number=1,sha256=digest,byte_size=byte_size,storage_key=key,created_by=user.id))
        record(db,user.id,"evidence.ingested","evidence",item.id,{"sha256":digest,"byte_size":byte_size})
        append_custody_event(db,evidence_id=item.id,action="EVIDENCE_INGESTED",actor_id=user.id,to_custodian_id=user.id,detail={"sha256":digest,"byte_size":byte_size,"filename":item.filename})
        db.commit()
        committed = True
        db.refresh(item)
        return evidence_out(item)
    except Exception:
        db.rollback()
        if storage_created and not committed:
            storage_path.unlink(missing_ok=True)
        raise
def evidence_out(i):
    return {"id":i.id,"case_id":i.case_id,"case_reference":i.case_reference,"filename":i.filename,"media_type":i.media_type,"byte_size":i.byte_size,"sha256":i.sha256,"status":i.status,"created_at":i.created_at}
@app.get("/api/v1/evidence")
def list_evidence(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    query=select(Evidence).order_by(Evidence.created_at.desc()).limit(200)
    if user.role != UserRole.admin:
        query=query.where((Evidence.current_custodian_id==user.id) | (Evidence.case_id.in_(select(Case.id).where((Case.created_by==user.id) | (Case.assigned_to==user.id)))))
    return [evidence_out(i) for i in db.scalars(query)]
def get_item(eid,db,user):
    item=db.get(Evidence,eid)
    # Evidence is private to its uploader. Only administrators can access
    # records across users. Return 404 for out-of-scope IDs to avoid disclosure.
    case_id = getattr(item, "case_id", None) if item else None
    if not item or (user.role != UserRole.admin and item.current_custodian_id != user.id and (not case_id or not db.scalar(select(Case.id).where(Case.id == case_id, (Case.created_by == user.id) | (Case.assigned_to == user.id))))):
        raise HTTPException(404,"Evidence not found")
    return item
@app.get("/api/v1/evidence/{evidence_id}")
def get_evidence(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return evidence_out(get_item(evidence_id,db,user))
@app.post("/api/v1/evidence/{evidence_id}/anchor")
def anchor_evidence(evidence_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    require_writer(user)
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
    require_writer(user)
    item=get_item(evidence_id,db,user)
    observed=current_stored_hash(item)
    if observed is None:
        integrity = "MISSING"
    elif observed != item.sha256:
        integrity = "TAMPERED"
    elif (Path(settings.storage_root) / item.storage_key).stat().st_size != item.byte_size:
        integrity = "TAMPERED"
    else:
        integrity = "VERIFIED"
    anchor=db.scalar(select(BlockchainAnchor).where(BlockchainAnchor.evidence_id==item.id).order_by(BlockchainAnchor.created_at.desc()))
    chain="not_configured"
    if blockchain_configured() and anchor:
        try:
            chain="confirmed" if verify_digest(item.id,anchor.sha256) and anchor.sha256==item.sha256 else "failed"
        except Exception:
            chain="unavailable"
    certificate = db.scalar(select(IntegrityCertificate).where(
        IntegrityCertificate.evidence_id == item.id, IntegrityCertificate.sha256 == item.sha256
    ).order_by(IntegrityCertificate.created_at.desc()))
    if integrity != "VERIFIED":
        cert = "FAILED"
    elif certificate is None:
        cert = "NOT_ISSUED"
    elif certificate.status == "REVOKED":
        cert = "REVOKED"
    else:
        payload = json.loads(certificate.payload_json)
        cert = "VERIFIED" if verify_payload_signature(payload, certificate.signature, certificate.public_key_pem) else "INVALID"
    record(db,user.id,"evidence.verified","evidence",item.id,{"integrity":integrity,"blockchain":chain})
    append_custody_event(db,evidence_id=item.id,action="INTEGRITY_VERIFIED",actor_id=user.id,from_custodian_id=item.current_custodian_id,to_custodian_id=item.current_custodian_id,detail={"integrity":integrity,"blockchain":chain,"observed_sha256":observed})
    db.commit()
    return {"evidence_id":item.id,"recorded_sha256":item.sha256,"observed_sha256":observed,"observed_size":Path(settings.storage_root, item.storage_key).stat().st_size if observed is not None else None,"recorded_size":item.byte_size,"integrity_status":integrity,"blockchain_status":chain,"certificate_status":cert,"statement":"Byte-level integrity checks do not establish factual truth, authorship, lawful collection, or admissibility."}
def require_writer(user: User) -> None:
    if user.role == UserRole.viewer:
        raise HTTPException(403, "Read-only role cannot modify evidence, custody or certificates")


def current_stored_hash(item: Evidence) -> str | None:
    root = Path(settings.storage_root).resolve()
    path = (root / item.storage_key).resolve()
    if path.parent != root or not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def certificate_out(certificate: IntegrityCertificate) -> dict:
    payload = json.loads(certificate.payload_json)
    return {
        "payload": payload,
        "signature": certificate.signature,
        "signature_algorithm": certificate.signature_algorithm,
        "signing_key_id": certificate.signing_key_id,
        "public_key_pem": certificate.public_key_pem,
        "signature_valid": verify_payload_signature(payload, certificate.signature, certificate.public_key_pem),
        "revocation": {"status": certificate.status, "revoked_at": certificate.revoked_at, "reason": certificate.revocation_reason},
    }


@app.get("/api/v1/evidence/{evidence_id}/certificate")
def get_certificate(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = get_item(evidence_id, db, user)
    certificate = db.scalar(select(IntegrityCertificate).where(
        IntegrityCertificate.evidence_id == item.id, IntegrityCertificate.sha256 == item.sha256
    ).order_by(IntegrityCertificate.created_at.desc()))
    if certificate is None:
        raise HTTPException(404, "No certificate has been issued for this evidence version")
    return certificate_out(certificate)


@app.post("/api/v1/evidence/{evidence_id}/certificate", status_code=201)
def issue_certificate(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    require_writer(user)
    item = get_item(evidence_id, db, user)
    if current_stored_hash(item) != item.sha256:
        raise HTTPException(409, "Certificate unavailable: stored evidence integrity verification failed")
    existing = db.scalar(select(IntegrityCertificate).where(
        IntegrityCertificate.evidence_id == item.id, IntegrityCertificate.sha256 == item.sha256
    ))
    if existing is not None:
        if existing.status == "REVOKED":
            raise HTTPException(409, "This certificate was revoked; a new evidence version is required")
        return certificate_out(existing)
    anchor = db.scalar(select(BlockchainAnchor).where(BlockchainAnchor.evidence_id == item.id).order_by(BlockchainAnchor.created_at.desc()))
    blockchain_status = "not_configured"
    if blockchain_configured() and anchor is not None:
        try:
            blockchain_status = "confirmed" if anchor.sha256 == item.sha256 and verify_digest(item.id, anchor.sha256) else "failed"
        except Exception:
            blockchain_status = "unavailable"
    issued_at = datetime.now(timezone.utc)
    certificate_id = str(uuid.uuid4())
    payload = {
        "certificate_id": certificate_id, "schema_version": 1, "product": "AscentIntegrity",
        "certificate_type": "document_integrity", "evidence_id": item.id, "sha256": item.sha256,
        "issuer_id": user.id, "issued_at": issued_at.isoformat(), "status": "ISSUED",
        "blockchain": {"status": blockchain_status, "transaction_hash": anchor.tx_hash if anchor else None,
                       "block_number": anchor.block_number if anchor else None, "digest": anchor.sha256 if anchor else None},
        "statement": "Stored bytes matched the recorded SHA-256 digest at issuance. This certificate does not prove factual truth, authorship, lawful collection, or legal admissibility."
    }
    try:
        signature, public_key_pem, key_id = sign_payload(payload)
    except Exception as exc:
        raise HTTPException(503, "Certificate signing is unavailable. Configure CERTIFICATE_SIGNING_PRIVATE_KEY.") from exc
    if not verify_payload_signature(payload, signature, public_key_pem):
        raise HTTPException(500, "Certificate signature self-check failed")
    certificate = IntegrityCertificate(
        id=certificate_id, evidence_id=item.id, sha256=item.sha256, issuer_id=user.id, schema_version=1,
        payload_json=json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        signature=signature, signature_algorithm="Ed25519", signing_key_id=key_id,
        public_key_pem=public_key_pem, status="ISSUED", created_at=issued_at,
    )
    db.add(certificate)
    record(db, user.id, "certificate.issued", "certificate", certificate_id,
           {"evidence_id": item.id, "sha256": item.sha256, "signing_key_id": key_id})
    append_custody_event(db, evidence_id=item.id, action="CERTIFICATE_ISSUED", actor_id=user.id,
        from_custodian_id=item.current_custodian_id, to_custodian_id=item.current_custodian_id,
        detail={"certificate_id": certificate_id, "sha256": item.sha256})
    try:
        db.commit()
        db.refresh(certificate)
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(IntegrityCertificate).where(
            IntegrityCertificate.evidence_id == item.id, IntegrityCertificate.sha256 == item.sha256
        ))
        if existing is None:
            raise HTTPException(409, "Certificate issuance conflicted; retry safely")
        return certificate_out(existing)
    return certificate_out(certificate)


@app.post("/api/v1/certificates/{certificate_id}/revoke")
def revoke_certificate(certificate_id: str, payload: RevokeCertificateIn,
                       db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    require_writer(user)
    reason = payload.reason.strip()
    if not reason or len(reason) > 500:
        raise HTTPException(422, "Revocation reason must be 1-500 characters")
    certificate = db.get(IntegrityCertificate, certificate_id)
    if certificate is None:
        raise HTTPException(404, "Certificate not found")
    item = get_item(certificate.evidence_id, db, user)
    if certificate.issuer_id != user.id and user.role != UserRole.admin:
        raise HTTPException(403, "Only the issuing user or an administrator can revoke this certificate")
    if certificate.status != "REVOKED":
        certificate.status = "REVOKED"
        certificate.revoked_at = datetime.now(timezone.utc)
        certificate.revocation_reason = reason
        record(db, user.id, "certificate.revoked", "certificate", certificate.id,
               {"evidence_id": item.id, "reason": reason})
        append_custody_event(db, evidence_id=item.id, action="CERTIFICATE_REVOKED", actor_id=user.id,
            from_custodian_id=item.current_custodian_id, to_custodian_id=item.current_custodian_id,
            reason=reason, detail={"certificate_id": certificate.id})
        db.commit()
        db.refresh(certificate)
    return certificate_out(certificate)


@app.get("/api/v1/public/certificates/{certificate_id}")
def get_public_certificate(certificate_id: str, db: Session = Depends(get_db)):
    certificate = db.get(IntegrityCertificate, certificate_id)
    if certificate is None:
        raise HTTPException(404, "Certificate not found")
    return certificate_out(certificate)


@app.post("/api/v1/public/certificates/{certificate_id}/verify")
async def verify_public_certificate(certificate_id: str, file: UploadFile | None = File(default=None),
                                    db: Session = Depends(get_db)):
    certificate = db.get(IntegrityCertificate, certificate_id)
    if certificate is None:
        raise HTTPException(404, "Certificate not found")
    payload = json.loads(certificate.payload_json)
    signature_valid = verify_payload_signature(payload, certificate.signature, certificate.public_key_pem)
    item = db.get(Evidence, certificate.evidence_id)
    observed = current_stored_hash(item) if item is not None else None
    submitted_hash = None
    if file is not None:
        submitted_hasher = hashlib.sha256()
        submitted_size = 0
        while chunk := await file.read(1024 * 1024):
            submitted_size += len(chunk)
            if submitted_size > settings.max_upload_bytes:
                await file.close()
                raise HTTPException(413, "Upload exceeds configured size limit")
            submitted_hasher.update(chunk)
        await file.close()
        if submitted_size == 0:
            raise HTTPException(422, "Empty files are not accepted")
        submitted_hash = submitted_hasher.hexdigest()
    if certificate.status == "REVOKED":
        status = "REVOKED"
    elif not signature_valid or observed != certificate.sha256:
        status = "INVALID" if observed is not None else "UNVERIFIABLE"
    elif submitted_hash is not None and submitted_hash != certificate.sha256:
        status = "DOCUMENT_MISMATCH"
    else:
        status = "VERIFIED"
    record(db, None, "certificate.public_verification", "certificate", certificate.id,
           {"status": status, "document_supplied": submitted_hash is not None})
    db.commit()
    return {"certificate_id": certificate.id, "status": status, "signature_valid": signature_valid,
            "stored_document_integrity": "matched" if observed == certificate.sha256 else "unavailable_or_mismatched",
            "blockchain_status": payload.get("blockchain", {}).get("status", "not_configured"),
            "submitted_document_match": submitted_hash == certificate.sha256 if submitted_hash is not None else None,
            "statement": "VERIFIED means the Ed25519 signature and stored evidence digest passed. This does not establish factual truth or legal validity. Trust the issuer key through a separate channel."}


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
    require_writer(user)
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
    require_writer(user)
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
    require_writer(user)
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
    require_writer(user)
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
    require_writer(user)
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
    return [{"id":e.id,"actor_id":e.actor_id,"action":e.action,"resource_type":e.resource_type,"resource_id":e.resource_id,"detail":e.detail,"previous_hash":e.previous_hash,"event_hash":e.event_hash,"created_at":e.created_at} for e in db.scalars(query)]

@app.get("/api/v1/audit/verify")
def verify_audit(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    if user.role != UserRole.admin:
        raise HTTPException(403, "Only administrators can verify the global audit ledger")
    events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())))
    result = verify_audit_ledger(events)
    record(db, user.id, "audit.ledger_verified", "audit", None, result)
    db.commit()
    return {**result, "statement": "This checks the stored audit hash chain. It cannot prevent a privileged database operator from rewriting every record and recomputing the chain."}
