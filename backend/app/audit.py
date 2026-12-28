"""Hash-linked audit ledger helpers."""

import hashlib
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditEvent

GENESIS_HASH = "0" * 64


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def canonical_payload(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _event_payload(event: AuditEvent) -> dict:
    return {
        "id": event.id,
        "actor_id": event.actor_id,
        "action": event.action,
        "resource_type": event.resource_type,
        "resource_id": event.resource_id,
        "detail": json.loads(event.detail),
        "previous_hash": event.previous_hash,
        "created_at": _timestamp(event.created_at),
    }


def append_audit_event(db: Session, actor, action: str, resource_type: str,
                      resource_id=None, detail: dict | None = None) -> AuditEvent:
    previous = db.scalar(
        select(AuditEvent)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(1)
    )
    event = AuditEvent(
        id=str(uuid.uuid4()),
        actor_id=actor,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        detail=canonical_payload(detail or {}),
        previous_hash=previous.event_hash if previous else GENESIS_HASH,
        created_at=datetime.now(timezone.utc),
    )
    event.event_hash = hashlib.sha256(canonical_payload(_event_payload(event)).encode("utf-8")).hexdigest()
    db.add(event)
    return event


def verify_audit_ledger(events: list[AuditEvent]) -> dict:
    previous_hash = GENESIS_HASH
    for index, event in enumerate(events, start=1):
        if event.previous_hash != previous_hash:
            return {"valid": False, "checked_events": index - 1,
                    "failed_event_id": event.id, "reason": "link_mismatch"}
        try:
            observed = hashlib.sha256(canonical_payload(_event_payload(event)).encode("utf-8")).hexdigest()
        except (TypeError, ValueError, json.JSONDecodeError):
            return {"valid": False, "checked_events": index - 1,
                    "failed_event_id": event.id, "reason": "invalid_event_payload"}
        if observed != event.event_hash:
            return {"valid": False, "checked_events": index - 1,
                    "failed_event_id": event.id, "reason": "event_hash_mismatch"}
        previous_hash = event.event_hash
    return {"valid": True, "checked_events": len(events),
            "head_hash": previous_hash, "reason": None}
