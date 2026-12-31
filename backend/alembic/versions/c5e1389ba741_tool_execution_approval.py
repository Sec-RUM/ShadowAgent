"""Add one-time execution bindings to tool approvals."""

import sqlalchemy as sa

from alembic import op

revision = "c5e1389ba741"
down_revision = "a7c4e9f1b3d6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("approval_requests")}
    if "execution_binding" not in columns:
        op.add_column("approval_requests", sa.Column("execution_binding", sa.String(64), nullable=True))
    if "execution_consumed_at" not in columns:
        op.add_column("approval_requests", sa.Column("execution_consumed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("approval_requests", "execution_consumed_at")
    op.drop_column("approval_requests", "execution_binding")
