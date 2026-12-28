"""Add a cryptographically verifiable hash chain to audit events."""

import hashlib
import json
from datetime import timezone

from alembic import op
import sqlalchemy as sa

revision = "0005_audit_hash_chain"
down_revision = "0004_integrity_certificates"
branch_labels = None
depends_on = None

GENESIS_HASH = "0" * 64


def _canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def upgrade():
    op.add_column("audit_events", sa.Column("previous_hash", sa.String(64), nullable=True))
    op.add_column("audit_events", sa.Column("event_hash", sa.String(64), nullable=True))
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT id, actor_id, action, resource_type, resource_id, detail, created_at "
        "FROM audit_events ORDER BY created_at ASC, id ASC"
    )).mappings().all()
    previous_hash = GENESIS_HASH
    for row in rows:
        created_at = row["created_at"]
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        payload = {
            "id": row["id"], "actor_id": row["actor_id"], "action": row["action"],
            "resource_type": row["resource_type"], "resource_id": row["resource_id"],
            "detail": json.loads(row["detail"]), "previous_hash": previous_hash,
            "created_at": created_at.isoformat(),
        }
        event_hash = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
        conn.execute(sa.text(
            "UPDATE audit_events SET previous_hash=:previous_hash, event_hash=:event_hash WHERE id=:id"
        ), {"id": row["id"], "previous_hash": previous_hash, "event_hash": event_hash})
        previous_hash = event_hash
    op.alter_column("audit_events", "previous_hash", nullable=False)
    op.alter_column("audit_events", "event_hash", nullable=False)
    op.create_index("ix_audit_events_event_hash", "audit_events", ["event_hash"], unique=True)


def downgrade():
    op.drop_index("ix_audit_events_event_hash", table_name="audit_events")
    op.drop_column("audit_events", "event_hash")
    op.drop_column("audit_events", "previous_hash")
