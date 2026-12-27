"""Append-only per-evidence hash-chained custody journal."""
import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import CustodyEvent

GENESIS_HASH = "0" * 64


def _canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _timestamp(value):
    # SQLite drops timezone metadata for DateTime(timezone=True); normalize
    # both naive UTC round-trips and aware PostgreSQL timestamps identically.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.isoformat()


def append_custody_event(db: Session, *, evidence_id: str, action: str,
                         actor_id: str, from_custodian_id=None,
                         to_custodian_id=None, reason: str = "",
                         detail: dict | None = None):
    # PostgreSQL row locks serialize concurrent appends for the same evidence.
    # SQLite (used by the fast unit suite) has no SELECT FOR UPDATE support;
    # its write transaction provides the test's single-writer behavior.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT id FROM evidence WHERE id = :id FOR UPDATE"),
            {"id": evidence_id},
        )
    previous = db.scalar(
        select(CustodyEvent)
        .where(CustodyEvent.evidence_id == evidence_id)
        .order_by(CustodyEvent.sequence_number.desc())
        .limit(1)
    )
    sequence = previous.sequence_number + 1 if previous else 1
    previous_hash = previous.event_hash if previous else GENESIS_HASH
    created_at = datetime.now(timezone.utc)
    payload = {
        "evidence_id": evidence_id,
        "sequence_number": sequence,
        "action": action,
        "actor_id": actor_id,
        "from_custodian_id": from_custodian_id,
        "to_custodian_id": to_custodian_id,
        "reason": reason,
        "detail": detail or {},
        "previous_hash": previous_hash,
        "created_at": _timestamp(created_at),
    }
    event_hash = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
    event = CustodyEvent(
        evidence_id=evidence_id,
        sequence_number=sequence,
        action=action,
        actor_id=actor_id,
        from_custodian_id=from_custodian_id,
        to_custodian_id=to_custodian_id,
        reason=reason,
        detail=_canonical(detail or {}),
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=created_at,
    )
    db.add(event)
    db.flush()
    return event


def verify_custody_chain(events):
    previous_hash = GENESIS_HASH
    expected_sequence = 1
    for event in events:
        if event.sequence_number != expected_sequence or event.previous_hash != previous_hash:
            return {
                "valid": False,
                "checked_events": expected_sequence - 1,
                "failed_sequence": event.sequence_number,
                "reason": "sequence_or_link_mismatch",
            }
        try:
            detail = json.loads(event.detail)
        except (TypeError, ValueError):
            return {
                "valid": False,
                "checked_events": expected_sequence - 1,
                "failed_sequence": event.sequence_number,
                "reason": "invalid_event_payload",
            }
        payload = {
            "evidence_id": event.evidence_id,
            "sequence_number": event.sequence_number,
            "action": event.action,
            "actor_id": event.actor_id,
            "from_custodian_id": event.from_custodian_id,
            "to_custodian_id": event.to_custodian_id,
            "reason": event.reason,
            "detail": detail,
            "previous_hash": event.previous_hash,
            "created_at": _timestamp(event.created_at),
        }
        observed = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
        if observed != event.event_hash:
            return {
                "valid": False,
                "checked_events": expected_sequence - 1,
                "failed_sequence": event.sequence_number,
                "reason": "event_hash_mismatch",
            }
        previous_hash = event.event_hash
        expected_sequence += 1
    return {
        "valid": True,
        "checked_events": expected_sequence - 1,
        "head_hash": previous_hash,
        "reason": None,
    }
