"""Add custody transfers and hash-chained custody events."""
from alembic import op
import sqlalchemy as sa

revision = "0002_chain_custody"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("evidence", sa.Column("current_custodian_id", sa.String(36), nullable=True))
    op.execute("UPDATE evidence SET current_custodian_id = uploaded_by")
    op.alter_column("evidence", "current_custodian_id", nullable=False)
    op.create_index("ix_evidence_current_custodian_id", "evidence", ["current_custodian_id"])
    op.create_foreign_key("fk_evidence_current_custodian", "evidence", "users", ["current_custodian_id"], ["id"])
    op.create_table(
        "custody_transfers",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False),
        sa.Column("from_user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("to_user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("requested_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_custody_transfers_evidence_id", "custody_transfers", ["evidence_id"])
    op.create_table(
        "custody_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("actor_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("from_custodian_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("to_custodian_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("detail", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("event_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("evidence_id", "sequence_number", name="uq_custody_evidence_sequence"),
    )
    op.create_index("ix_custody_events_evidence_id", "custody_events", ["evidence_id"])


def downgrade():
    op.drop_table("custody_events")
    op.drop_index("ix_custody_transfers_evidence_id", table_name="custody_transfers")
    op.drop_table("custody_transfers")
    op.drop_constraint("fk_evidence_current_custodian", "evidence", type_="foreignkey")
    op.drop_index("ix_evidence_current_custodian_id", table_name="evidence")
    op.drop_column("evidence", "current_custodian_id")
