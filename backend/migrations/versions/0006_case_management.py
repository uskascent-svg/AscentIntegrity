"""Add cases and link evidence to a case."""
from alembic import op
import sqlalchemy as sa

revision = "0006_case_management"
down_revision = "0005_audit_hash_chain"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table(
        "cases",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("case_number", sa.String(100), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("priority", sa.String(16), nullable=False, server_default="normal"),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("assigned_to", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("case_number", name="uq_cases_case_number"),
    )
    op.create_index("ix_cases_case_number", "cases", ["case_number"])
    op.create_index("ix_cases_status", "cases", ["status"])
    op.create_index("ix_cases_created_by", "cases", ["created_by"])
    op.create_index("ix_cases_assigned_to", "cases", ["assigned_to"])
    op.add_column("evidence", sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id"), nullable=True))
    op.create_index("ix_evidence_case_id", "evidence", ["case_id"])

def downgrade():
    op.drop_index("ix_evidence_case_id", table_name="evidence")
    op.drop_column("evidence", "case_id")
    op.drop_index("ix_cases_assigned_to", table_name="cases")
    op.drop_index("ix_cases_created_by", table_name="cases")
    op.drop_index("ix_cases_status", table_name="cases")
    op.drop_index("ix_cases_case_number", table_name="cases")
    op.drop_table("cases")
