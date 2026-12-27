"""Offline verifier for an AscentIntegrity signed custody checkpoint.

Run from backend/: python -m scripts.verify_custody_checkpoint checkpoint.json --trusted-public-key BASE64
The trusted public key must be obtained/pinned independently of the checkpoint file.
"""
import argparse
import json
import sys
from pathlib import Path

from app.custody_export import verify_signed_checkpoint


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path, help="Path to exported checkpoint JSON")
    parser.add_argument(
        "--trusted-public-key",
        required=True,
        help="Base64-encoded Ed25519 public key obtained through a trusted channel",
    )
    args = parser.parse_args()
    try:
        envelope = json.loads(args.checkpoint.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"valid": False, "error": f"cannot_read_checkpoint: {exc}"}))
        return 2

    valid = verify_signed_checkpoint(envelope, args.trusted_public_key)
    manifest = envelope.get("manifest", {}) if isinstance(envelope, dict) else {}
    result = {
        "valid": valid,
        "algorithm": envelope.get("algorithm") if isinstance(envelope, dict) else None,
        "key_id": envelope.get("key_id") if isinstance(envelope, dict) else None,
        "evidence_id": manifest.get("evidence_id"),
        "event_count": manifest.get("event_count"),
        "head_hash": manifest.get("head_hash"),
        "verification": "signature_and_event_chain_valid" if valid else "invalid_signature_or_event_chain",
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
