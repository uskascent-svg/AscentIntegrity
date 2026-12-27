import base64
import hashlib
import io
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from botocore.exceptions import ClientError

from app import checkpoint_retention as retention
from app.config import settings
from app.db import Base
from app.custody import append_custody_event
from app.models import CustodyCheckpointRetention, Evidence, User, UserRole


class FakeObjectLockS3:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kwargs):
        version = "version-1"
        self.objects[(kwargs["Key"], version)] = {
            "body": kwargs["Body"],
            "metadata": kwargs["Metadata"],
            "mode": kwargs["ObjectLockMode"],
            "until": kwargs["ObjectLockRetainUntilDate"],
        }
        return {"VersionId": version}

    def head_object(self, **kwargs):
        item = self.objects.get((kwargs["Key"], kwargs.get("VersionId", "version-1")))
        if item is None:
            raise ClientError({"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject")
        return {
            "VersionId": kwargs.get("VersionId", "version-1"),
            "Metadata": item["metadata"],
            "ObjectLockMode": item["mode"],
            "ObjectLockRetainUntilDate": item["until"],
        }

    def get_object(self, **kwargs):
        item = self.objects[(kwargs["Key"], kwargs.get("VersionId", "version-1"))]
        return {
            "Body": io.BytesIO(item["body"]),
            "ObjectLockMode": item["mode"],
            "ObjectLockRetainUntilDate": item["until"],
        }

    def put_object_retention(self, **kwargs):
        item = self.objects[(kwargs["Key"], kwargs["VersionId"])]
        item["mode"] = kwargs["Retention"]["Mode"]
        item["until"] = kwargs["Retention"]["RetainUntilDate"]


def _keys():
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(private_raw).decode(), base64.b64encode(public_raw).decode()


def test_checkpoint_is_retained_and_independently_verified(monkeypatch):
    private_key, public_key = _keys()
    monkeypatch.setattr(settings, "checkpoint_retention_enabled", True)
    monkeypatch.setattr(settings, "checkpoint_s3_bucket", "immutable-test-bucket")
    monkeypatch.setattr(settings, "checkpoint_s3_prefix", "test/checkpoints")
    monkeypatch.setattr(settings, "checkpoint_retention_days", 30)
    monkeypatch.setattr(settings, "custody_signing_private_key", private_key)
    monkeypatch.setattr(settings, "custody_signing_public_key", public_key)

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s3 = FakeObjectLockS3()
    with Session() as db:
        user = User(email="retention@example.test", password_hash="hash", role=UserRole.analyst)
        db.add(user)
        db.flush()
        evidence = Evidence(
            case_reference="RET-001", filename="sample.bin", media_type="application/octet-stream",
            byte_size=3, sha256="a" * 64, storage_key="retention-object",
            uploaded_by=user.id, current_custodian_id=user.id,
        )
        db.add(evidence)
        db.flush()
        append_custody_event(
            db, evidence_id=evidence.id, action="EVIDENCE_INGESTED",
            actor_id=user.id, to_custodian_id=user.id, detail={"sha256": "a" * 64},
        )
        db.commit()

        result = retention.retain_checkpoint(db, evidence, s3)
        assert result["status"] == "retained"
        record = db.query(CustodyCheckpointRetention).one()
        assert record.retention_mode == "COMPLIANCE"
        assert record.object_version_id == "version-1"
        first_deadline = record.retain_until
        assert retention.retain_checkpoint(db, evidence, s3)["status"] == "already_retained"

        # Simulate a crash after object upload but before the DB receipt commit.
        db.delete(record)
        db.commit()
        retried = retention.retain_checkpoint(db, evidence, s3)
        assert retried["status"] == "retained"
        record = db.query(CustodyCheckpointRetention).one()
        assert record.retain_until == first_deadline

        verified = retention.verify_retained_checkpoint(db, record, s3)
        assert verified["status"] == "verified"
        assert record.last_verified_at is not None

        stored = s3.objects[(record.object_key, record.object_version_id)]
        stored["body"] = stored["body"] + b"tampered"
        failed = retention.verify_retained_checkpoint(db, record, s3)
        assert failed["status"] == "verification_failed"
        assert record.status == "verification_failed"
    Base.metadata.drop_all(engine)
    engine.dispose()
