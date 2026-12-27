"""Portable Ed25519-signed custody checkpoint envelopes.

The public key is included for discovery, not trust. Verifiers must pin or
obtain the expected public key through an independent trusted channel.
"""
import base64
import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS_HASH = "0" * 64


def canonical_json(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _canonical_timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat()


def create_signed_checkpoint(manifest: dict, private_key_b64: str) -> dict:
    raw_key = base64.b64decode(private_key_b64, validate=True)
    if len(raw_key) != 32:
        raise ValueError("Ed25519 private key must decode to exactly 32 bytes")
    private_key = Ed25519PrivateKey.from_private_bytes(raw_key)
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signature = private_key.sign(canonical_json(manifest))
    return {
        "algorithm": "Ed25519",
        "key_id": hashlib.sha256(public_bytes).hexdigest()[:24],
        "public_key": base64.b64encode(public_bytes).decode("ascii"),
        "manifest": manifest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_signed_checkpoint(envelope: dict, trusted_public_key_b64: str) -> bool:
    """Verify signature, pinned key identity, event sequence, links and hashes."""
    if envelope.get("algorithm") != "Ed25519":
        return False
    try:
        trusted_bytes = base64.b64decode(trusted_public_key_b64, validate=True)
        embedded_bytes = base64.b64decode(envelope["public_key"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        manifest = envelope["manifest"]
        if len(trusted_bytes) != 32 or embedded_bytes != trusted_bytes:
            return False
        expected_key_id = hashlib.sha256(trusted_bytes).hexdigest()[:24]
        if envelope.get("key_id") != expected_key_id:
            return False
        Ed25519PublicKey.from_public_bytes(trusted_bytes).verify(
            signature, canonical_json(manifest)
        )

        events = manifest["events"]
        if manifest["event_count"] != len(events):
            return False
        previous_hash = GENESIS_HASH
        for expected_sequence, event in enumerate(events, start=1):
            if event["sequence_number"] != expected_sequence:
                return False
            if event["previous_hash"] != previous_hash:
                return False
            payload = {
                "evidence_id": manifest["evidence_id"],
                "sequence_number": event["sequence_number"],
                "action": event["action"],
                "actor_id": event["actor_id"],
                "from_custodian_id": event["from_custodian_id"],
                "to_custodian_id": event["to_custodian_id"],
                "reason": event["reason"],
                "detail": event["detail"],
                "previous_hash": event["previous_hash"],
                "created_at": _canonical_timestamp(event["created_at"]),
            }
            observed = hashlib.sha256(canonical_json(payload)).hexdigest()
            if observed != event["event_hash"]:
                return False
            previous_hash = event["event_hash"]
        return manifest["head_hash"] == previous_hash
    except (KeyError, TypeError, ValueError):
        return False
    except Exception:
        return False
