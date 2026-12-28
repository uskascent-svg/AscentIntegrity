import enum, uuid
from datetime import datetime, timezone
from sqlalchemy import String, DateTime, ForeignKey, Text, Enum, BigInteger, Boolean, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.db import Base
def utcnow(): return datetime.now(timezone.utc)
class UserRole(str, enum.Enum):
    admin="admin"
    analyst="analyst"
    viewer="viewer"
class User(Base):
    __tablename__="users"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    email: Mapped[str]=mapped_column(String(320),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(String(255))
    role: Mapped[UserRole]=mapped_column(Enum(UserRole),default=UserRole.analyst)
    is_active: Mapped[bool]=mapped_column(Boolean,default=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
class Case(Base):
    __tablename__="cases"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    case_number: Mapped[str]=mapped_column(String(100),unique=True,index=True)
    title: Mapped[str]=mapped_column(String(200))
    description: Mapped[str]=mapped_column(Text,default="")
    status: Mapped[str]=mapped_column(String(24),default="open",index=True)
    priority: Mapped[str]=mapped_column(String(16),default="normal")
    created_by: Mapped[str]=mapped_column(ForeignKey("users.id"),index=True)
    assigned_to: Mapped[str|None]=mapped_column(ForeignKey("users.id"),nullable=True,index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow,onupdate=utcnow)
class Evidence(Base):
    __tablename__="evidence"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    case_reference: Mapped[str]=mapped_column(String(100),index=True)
    filename: Mapped[str]=mapped_column(String(255))
    media_type: Mapped[str]=mapped_column(String(150),default="application/octet-stream")
    byte_size: Mapped[int]=mapped_column(BigInteger)
    sha256: Mapped[str]=mapped_column(String(64),index=True)
    storage_key: Mapped[str]=mapped_column(String(80),unique=True)
    uploaded_by: Mapped[str]=mapped_column(ForeignKey("users.id"))
    current_custodian_id: Mapped[str]=mapped_column(ForeignKey("users.id"),index=True)
    case_id: Mapped[str|None]=mapped_column(ForeignKey("cases.id"),nullable=True,index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    status: Mapped[str]=mapped_column(String(24),default="stored")
class EvidenceVersion(Base):
    __tablename__="evidence_versions"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence.id"),index=True)
    version_number: Mapped[int]=mapped_column()
    sha256: Mapped[str]=mapped_column(String(64))
    byte_size: Mapped[int]=mapped_column(BigInteger)
    storage_key: Mapped[str]=mapped_column(String(80),unique=True)
    created_by: Mapped[str]=mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
class AuditEvent(Base):
    __tablename__="audit_events"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    actor_id: Mapped[str|None]=mapped_column(ForeignKey("users.id"),nullable=True)
    action: Mapped[str]=mapped_column(String(100),index=True)
    resource_type: Mapped[str]=mapped_column(String(80))
    resource_id: Mapped[str|None]=mapped_column(String(36),nullable=True)
    detail: Mapped[str]=mapped_column(Text,default="{}")
    previous_hash: Mapped[str]=mapped_column(String(64),nullable=False,default="0" * 64)
    event_hash: Mapped[str]=mapped_column(String(64),unique=True,nullable=False,default="")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
class BlockchainAnchor(Base):
    __tablename__="blockchain_anchors"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence.id"),index=True)
    sha256: Mapped[str]=mapped_column(String(64))
    status: Mapped[str]=mapped_column(String(24),default="not_configured")
    tx_hash: Mapped[str|None]=mapped_column(String(80),nullable=True)
    block_number: Mapped[int|None]=mapped_column(nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)

class CustodyEvent(Base):
    __tablename__="custody_events"
    __table_args__ = (UniqueConstraint("evidence_id", "sequence_number", name="uq_custody_evidence_sequence"),)
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence.id"),index=True)
    sequence_number: Mapped[int]=mapped_column()
    action: Mapped[str]=mapped_column(String(40))
    actor_id: Mapped[str]=mapped_column(ForeignKey("users.id"))
    from_custodian_id: Mapped[str|None]=mapped_column(ForeignKey("users.id"),nullable=True)
    to_custodian_id: Mapped[str|None]=mapped_column(ForeignKey("users.id"),nullable=True)
    reason: Mapped[str]=mapped_column(Text,default="")
    detail: Mapped[str]=mapped_column(Text,default="{}")
    previous_hash: Mapped[str]=mapped_column(String(64))
    event_hash: Mapped[str]=mapped_column(String(64),unique=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
class CustodyTransfer(Base):
    __tablename__="custody_transfers"
    id: Mapped[str]=mapped_column(String(36),primary_key=True,default=lambda:str(uuid.uuid4()))
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence.id"),index=True)
    from_user_id: Mapped[str]=mapped_column(ForeignKey("users.id"))
    to_user_id: Mapped[str]=mapped_column(ForeignKey("users.id"))
    requested_by: Mapped[str]=mapped_column(ForeignKey("users.id"))
    reason: Mapped[str]=mapped_column(Text)
    status: Mapped[str]=mapped_column(String(20),default="pending")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=utcnow)
    resolved_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)

 
class CustodyCheckpointRetention(Base):
    __tablename__ = "custody_checkpoint_retention"
    __table_args__ = (
        UniqueConstraint("evidence_id", "head_hash", name="uq_checkpoint_evidence_head"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), index=True)
    event_count: Mapped[int] = mapped_column()
    head_hash: Mapped[str] = mapped_column(String(64))
    object_key: Mapped[str] = mapped_column(String(1024), unique=True)
    object_version_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    object_sha256: Mapped[str] = mapped_column(String(64))
    retention_mode: Mapped[str] = mapped_column(String(16), default="COMPLIANCE")
    retain_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(24), default="retained")
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntegrityCertificate(Base):
    __tablename__ = "integrity_certificates"
    __table_args__ = (
        UniqueConstraint("evidence_id", "sha256", name="uq_certificate_evidence_digest"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    issuer_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    schema_version: Mapped[int] = mapped_column(default=1)
    payload_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(Text)
    signature_algorithm: Mapped[str] = mapped_column(String(24), default="Ed25519")
    signing_key_id: Mapped[str] = mapped_column(String(120))
    public_key_pem: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="ISSUED", index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
