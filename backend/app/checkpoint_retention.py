"""S3 Object Lock-backed retention and verification for signed custody checkpoints."""
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.custody import verify_custody_chain
from app.custody_export import create_signed_checkpoint, verify_signed_checkpoint
from app.models import AuditEvent, CustodyCheckpointRetention, CustodyEvent, Evidence


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def s3_client():
    kwargs = {"region_name": settings.checkpoint_s3_region}
    if settings.checkpoint_s3_endpoint_url:
        kwargs["endpoint_url"] = settings.checkpoint_s3_endpoint_url
    if settings.checkpoint_s3_access_key_id:
        kwargs["aws_access_key_id"] = settings.checkpoint_s3_access_key_id
        kwargs["aws_secret_access_key"] = settings.checkpoint_s3_secret_access_key
    return boto3.client("s3", **kwargs)


def _manifest(evidence, events, integrity):
    return {
        "format": "ascentintegrity-custody-checkpoint-v1",
        "evidence_id": evidence.id,
        "case_reference": evidence.case_reference,
        "evidence_sha256": evidence.sha256,
        "current_custodian_id": evidence.current_custodian_id,
        # Stable for a given chain head, so a retry after an upload/DB crash
        # produces byte-identical signed content at the deterministic object key.
        "generated_at": events[-1].created_at.isoformat(),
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


def _get_existing_object(client, key):
    try:
        return client.head_object(Bucket=settings.checkpoint_s3_bucket, Key=key)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if code in {"404", "NoSuchKey", "NotFound"} or status == 404:
            return None
        raise


def _read_object(client, key, version_id=None):
    args = {"Bucket": settings.checkpoint_s3_bucket, "Key": key}
    if version_id:
        args["VersionId"] = version_id
    response = client.get_object(**args)
    try:
        return response["Body"].read(), response
    finally:
        response["Body"].close()


def retain_checkpoint(db: Session, evidence: Evidence, client=None):
    if not settings.checkpoint_retention_enabled:
        raise RuntimeError("External checkpoint retention is disabled")
    if not settings.custody_signing_private_key or not settings.custody_signing_public_key:
        raise RuntimeError("Checkpoint signing keys are not configured")
    client = client or s3_client()
    events = list(db.scalars(
        select(CustodyEvent)
        .where(CustodyEvent.evidence_id == evidence.id)
        .order_by(CustodyEvent.sequence_number.asc())
    ))
    integrity = verify_custody_chain(events)
    if not integrity["valid"] or not events:
        raise ValueError(f"Custody chain is invalid or empty for evidence {evidence.id}")

    existing_record = db.scalar(select(CustodyCheckpointRetention).where(
        CustodyCheckpointRetention.evidence_id == evidence.id,
        CustodyCheckpointRetention.head_hash == integrity["head_hash"],
    ))
    if existing_record:
        return {"status": "already_retained", "record_id": existing_record.id,
                "object_key": existing_record.object_key}

    envelope = create_signed_checkpoint(
        _manifest(evidence, events, integrity), settings.custody_signing_private_key
    )
    payload = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    object_sha256 = hashlib.sha256(payload).hexdigest()
    key = f"{settings.checkpoint_s3_prefix.strip('/')}/{evidence.id}/{integrity['head_hash']}.json"
    retain_until = datetime.now(timezone.utc) + timedelta(days=settings.checkpoint_retention_days)
    head = _get_existing_object(client, key)

    if head:
        version_id = head.get("VersionId")
        if not version_id:
            raise RuntimeError("Checkpoint bucket must have versioning and Object Lock enabled")
        existing_body, object_response = _read_object(client, key, version_id)
        if hashlib.sha256(existing_body).hexdigest() != object_sha256:
            raise RuntimeError("An immutable object already exists at the checkpoint key with different bytes")
        existing_envelope = json.loads(existing_body)
        if not verify_signed_checkpoint(existing_envelope, settings.custody_signing_public_key):
            raise RuntimeError("Existing retained checkpoint failed independent signature/chain verification")
        if (existing_envelope["manifest"]["evidence_id"] != evidence.id
                or existing_envelope["manifest"]["head_hash"] != integrity["head_hash"]):
            raise RuntimeError("Existing immutable object does not match the expected evidence and chain head")
        mode = object_response.get("ObjectLockMode") or head.get("ObjectLockMode")
        locked_until = object_response.get("ObjectLockRetainUntilDate") or head.get("ObjectLockRetainUntilDate")
        if mode != "COMPLIANCE" or not locked_until:
            raise RuntimeError("Existing checkpoint object is not protected by COMPLIANCE retention")
        # Reuse the original immutable deadline; retries must not slide retention.
        retain_until = locked_until
    else:
        response = client.put_object(
            Bucket=settings.checkpoint_s3_bucket,
            Key=key,
            Body=payload,
            ContentType="application/json",
            Metadata={"sha256": object_sha256, "evidence-id": evidence.id,
                      "chain-head": integrity["head_hash"]},
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=retain_until,
            ChecksumSHA256=base64.b64encode(bytes.fromhex(object_sha256)).decode("ascii"),
        )
        version_id = response.get("VersionId")
        if not version_id:
            raise RuntimeError("S3 did not return an object version; enable bucket versioning and Object Lock")
        head = client.head_object(
            Bucket=settings.checkpoint_s3_bucket, Key=key, VersionId=version_id
        )
        if (head.get("ObjectLockMode") != "COMPLIANCE"
                or not head.get("ObjectLockRetainUntilDate")
                or head["ObjectLockRetainUntilDate"] < retain_until):
            raise RuntimeError("S3 did not confirm the requested COMPLIANCE retention deadline")

    record = CustodyCheckpointRetention(
        evidence_id=evidence.id, event_count=len(events), head_hash=integrity["head_hash"],
        object_key=key, object_version_id=version_id, object_sha256=object_sha256,
        retention_mode="COMPLIANCE", retain_until=retain_until, status="retained",
    )
    db.add(record)
    db.add(AuditEvent(
        actor_id=None, action="custody.checkpoint.retained", resource_type="evidence",
        resource_id=evidence.id,
        detail=json.dumps({"head_hash": integrity["head_hash"], "object_key": key,
                           "object_version_id": version_id, "retain_until": retain_until.isoformat()},
                          sort_keys=True),
    ))
    db.commit()
    return {"status": "retained", "record_id": record.id, "object_key": key,
            "version_id": version_id, "head_hash": integrity["head_hash"],
            "retain_until": retain_until.isoformat()}


def retain_all_checkpoints(db: Session, client=None):
    results = []
    evidences = list(db.scalars(select(Evidence).order_by(Evidence.created_at.asc())))
    for evidence in evidences:
        try:
            results.append({"evidence_id": evidence.id, **retain_checkpoint(db, evidence, client)})
        except Exception as exc:
            db.rollback()
            db.add(AuditEvent(
                actor_id=None, action="custody.checkpoint.retention_failed",
                resource_type="evidence", resource_id=evidence.id,
                detail=json.dumps({"error": str(exc)[:1000]}, sort_keys=True),
            ))
            db.commit()
            results.append({"evidence_id": evidence.id, "status": "failed",
                            "error": str(exc)[:500]})
    return results


def verify_retained_checkpoint(db: Session, record: CustodyCheckpointRetention, client=None):
    client = client or s3_client()
    try:
        body, response = _read_object(client, record.object_key, record.object_version_id)
        if hashlib.sha256(body).hexdigest() != record.object_sha256:
            raise ValueError("Retained object SHA-256 does not match the database receipt")
        envelope = json.loads(body)
        if not verify_signed_checkpoint(envelope, settings.custody_signing_public_key):
            raise ValueError("Signature, pinned key, or custody event chain verification failed")
        manifest = envelope["manifest"]
        if manifest["evidence_id"] != record.evidence_id or manifest["head_hash"] != record.head_hash:
            raise ValueError("Checkpoint identity or chain head does not match its retention receipt")
        mode = response.get("ObjectLockMode")
        locked_until = response.get("ObjectLockRetainUntilDate")
        if mode != "COMPLIANCE" or not locked_until or _utc(locked_until) < _utc(record.retain_until):
            raise ValueError("Object Lock COMPLIANCE retention is missing or shorter than the recorded policy")
        record.status = "verified"
        record.last_verified_at = datetime.now(timezone.utc)
        record.last_error = None
        db.add(AuditEvent(
            actor_id=None, action="custody.checkpoint.verified", resource_type="evidence",
            resource_id=record.evidence_id,
            detail=json.dumps({"head_hash": record.head_hash, "object_key": record.object_key,
                               "verified_at": record.last_verified_at.isoformat()}, sort_keys=True),
        ))
        db.commit()
        return {"record_id": record.id, "status": "verified", "head_hash": record.head_hash}
    except Exception as exc:
        db.rollback()
        record.status = "verification_failed"
        record.last_error = str(exc)[:1000]
        db.commit()
        return {"record_id": record.id, "status": "verification_failed",
                "error": str(exc)[:500]}


def verify_all_retained_checkpoints(db: Session, client=None):
    records = list(db.scalars(
        select(CustodyCheckpointRetention).order_by(CustodyCheckpointRetention.created_at.asc())
    ))
    return [verify_retained_checkpoint(db, record, client) for record in records]
