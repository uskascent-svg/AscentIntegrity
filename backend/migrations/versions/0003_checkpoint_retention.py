"""Track externally retained immutable custody checkpoints."""
from alembic import op
import sqlalchemy as sa

revision = "0003_checkpoint_retention"
down_revision = "0002_chain_custody"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "custody_checkpoint_retention",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id"), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(64), nullable=False),
        sa.Column("object_key", sa.String(1024), nullable=False, unique=True),
        sa.Column("object_version_id", sa.String(512), nullable=True),
        sa.Column("object_sha256", sa.String(64), nullable=False),
        sa.Column("retention_mode", sa.String(16), nullable=False, server_default="COMPLIANCE"),
        sa.Column("retain_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="retained"),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("evidence_id", "head_hash", name="uq_checkpoint_evidence_head"),
    )
    op.create_index(
        "ix_custody_checkpoint_retention_evidence_id",
        "custody_checkpoint_retention", ["evidence_id"]
    )


def downgrade():
    op.drop_index(
        "ix_custody_checkpoint_retention_evidence_id",
        table_name="custody_checkpoint_retention"
    )
    op.drop_table("custody_checkpoint_retention")
