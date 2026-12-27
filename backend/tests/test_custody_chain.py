import hashlib
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from app.custody import GENESIS_HASH, verify_custody_chain


def make_event(sequence, previous_hash, action="EVIDENCE_INGESTED", reason=""):
    created_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    payload = {
        "evidence_id": "evidence-1",
        "sequence_number": sequence,
        "action": action,
        "actor_id": "user-1",
        "from_custodian_id": None,
        "to_custodian_id": "user-1",
        "reason": reason,
        "detail": {"sha256": "a" * 64},
        "previous_hash": previous_hash,
        "created_at": created_at.isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return SimpleNamespace(
        evidence_id="evidence-1", sequence_number=sequence, action=action,
        actor_id="user-1", from_custodian_id=None, to_custodian_id="user-1",
        reason=reason, detail=json.dumps({"sha256": "a" * 64}, sort_keys=True,
                                        separators=(",", ":"), ensure_ascii=False),
        previous_hash=previous_hash, event_hash=digest, created_at=created_at,
    )


def test_empty_chain_is_valid_genesis():
    result = verify_custody_chain([])
    assert result["valid"] is True
    assert result["checked_events"] == 0
    assert result["head_hash"] == GENESIS_HASH


def test_valid_hash_chain_passes():
    first = make_event(1, GENESIS_HASH)
    second = make_event(2, first.event_hash, action="INTEGRITY_VERIFIED")
    result = verify_custody_chain([first, second])
    assert result["valid"] is True
    assert result["checked_events"] == 2
    assert result["head_hash"] == second.event_hash


def test_modified_event_payload_fails_verification():
    event = make_event(1, GENESIS_HASH)
    event.reason = "silently altered"
    result = verify_custody_chain([event])
    assert result["valid"] is False
    assert result["reason"] == "event_hash_mismatch"


def test_broken_previous_hash_fails_verification():
    event = make_event(1, "f" * 64)
    result = verify_custody_chain([event])
    assert result["valid"] is False
    assert result["reason"] == "sequence_or_link_mismatch"


def test_missing_sequence_fails_verification():
    event = make_event(2, GENESIS_HASH)
    result = verify_custody_chain([event])
    assert result["valid"] is False
    assert result["reason"] == "sequence_or_link_mismatch"
