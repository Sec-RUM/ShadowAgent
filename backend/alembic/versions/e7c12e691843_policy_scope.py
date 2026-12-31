"""Align unique policy names with the existing organization-scoped API."""

import sqlalchemy as sa

from alembic import op

revision = "e7c12e691843"
down_revision = "c5e1389ba741"
branch_labels = None
depends_on = None

TABLE = "security_policies"
GLOBAL = "ix_security_policies_name"
SCOPED = "uq_security_policy_org_name"
SHARED = "uq_security_policy_platform_name"


def upgrade() -> None:
    connection = op.get_bind()
    indexes = {item["name"] for item in sa.inspect(connection).get_indexes(TABLE)}
    if SCOPED not in indexes:
        op.create_index(SCOPED, TABLE, ["org_id", "name"], unique=True)
    if SHARED not in indexes and connection.dialect.name in {"sqlite", "postgresql"}:
        op.create_index(
            SHARED, TABLE, ["name"], unique=True,
            sqlite_where=sa.text("org_id IS NULL"),
            postgresql_where=sa.text("org_id IS NULL"),
        )
    if GLOBAL in indexes:
        op.drop_index(GLOBAL, table_name=TABLE)


def downgrade() -> None:
    connection = op.get_bind()
    conflict = connection.execute(
        sa.text("SELECT 1 FROM security_policies GROUP BY name HAVING COUNT(*) > 1 LIMIT 1")
    ).first()
    if conflict:
        raise RuntimeError("Resolve duplicate security policy names across organizations before downgrade.")
    op.create_index(GLOBAL, TABLE, ["name"], unique=True)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.drop_index(SHARED, table_name=TABLE)
    op.drop_index(SCOPED, table_name=TABLE)
