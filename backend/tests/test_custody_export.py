import base64
import hashlib
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.custody_export import (
    GENESIS_HASH,
    canonical_json,
    create_signed_checkpoint,
    verify_signed_checkpoint,
)


def _manifest():
    created_at = datetime.now(timezone.utc).isoformat()
    event = {
        "sequence_number": 1,
        "action": "EVIDENCE_INGESTED",
        "actor_id": "actor-1",
        "from_custodian_id": None,
        "to_custodian_id": "holder-1",
        "reason": "",
        "detail": {"sha256": "a" * 64},
        "previous_hash": GENESIS_HASH,
        "created_at": created_at,
    }
    payload = {
        "evidence_id": "evidence-1",
        "sequence_number": 1,
        "action": event["action"],
        "actor_id": event["actor_id"],
        "from_custodian_id": event["from_custodian_id"],
        "to_custodian_id": event["to_custodian_id"],
        "reason": event["reason"],
        "detail": event["detail"],
        "previous_hash": event["previous_hash"],
        "created_at": created_at,
    }
    event["event_hash"] = hashlib.sha256(canonical_json(payload)).hexdigest()
    return {
        "format": "ascentintegrity-custody-checkpoint-v1",
        "evidence_id": "evidence-1",
        "event_count": 1,
        "head_hash": event["event_hash"],
        "events": [event],
    }


def _keys():
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(private_bytes).decode("ascii"),
        base64.b64encode(public_bytes).decode("ascii"),
    )


def test_signed_checkpoint_verifies_signature_and_event_chain():
    private_key, trusted_public = _keys()
    envelope = create_signed_checkpoint(_manifest(), private_key)
    assert verify_signed_checkpoint(envelope, trusted_public)


def test_signed_checkpoint_rejects_tampering_and_untrusted_key():
    private_key, trusted_public = _keys()
    _, other_public = _keys()
    envelope = create_signed_checkpoint(_manifest(), private_key)
    envelope["manifest"]["events"][0]["action"] = "ALTERED"
    assert not verify_signed_checkpoint(envelope, trusted_public)
    assert not verify_signed_checkpoint(envelope, other_public)


def test_signed_checkpoint_rejects_broken_event_hash_even_if_resigned():
    private_key, trusted_public = _keys()
    manifest = _manifest()
    manifest["events"][0]["event_hash"] = "f" * 64
    envelope = create_signed_checkpoint(manifest, private_key)
    assert not verify_signed_checkpoint(envelope, trusted_public)
