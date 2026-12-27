"""Independently verify every externally retained custody checkpoint.

Run from backend/: python -m scripts.verify_retained_checkpoints
Schedule separately from retention to detect later deletion, corruption or lock-policy drift.
"""
import json
import sys

from app.checkpoint_retention import verify_all_retained_checkpoints
from app.db import SessionLocal


def main():
    db = SessionLocal()
    try:
        results = verify_all_retained_checkpoints(db)
    finally:
        db.close()
    print(json.dumps({"job": "custody_checkpoint_verification", "results": results}, indent=2))
    return 1 if any(item.get("status") != "verified" for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
