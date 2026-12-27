"""Create signed custody snapshots and retain them in S3 Object Lock COMPLIANCE mode.

Run from backend/: python -m scripts.retain_custody_checkpoints
Schedule this command with the deployment platform's cron/scheduler.
"""
import json
import sys

from app.checkpoint_retention import retain_all_checkpoints
from app.db import SessionLocal


def main():
    db = SessionLocal()
    try:
        results = retain_all_checkpoints(db)
    finally:
        db.close()
    print(json.dumps({"job": "custody_checkpoint_retention", "results": results}, indent=2))
    return 1 if any(item.get("status") == "failed" for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
