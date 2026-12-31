"""budget governance: budget_policies + usage period indexes

Revision ID: b4c5d6e7f8a9
Revises: a9b8c7d6e5f4
Create Date: 2026-12-31

Adds ``budget_policies`` (per org / API key / model token and USD caps with a
day/month period, soft alert threshold and one-alert-per-period claim column)
plus composite ``(org_id, created_at)`` / ``(api_key_id, created_at)`` indexes
on ``usage_records`` so request-path period aggregates stay index-backed.
Idempotent: ``init_database()``'s ``create_all`` may have created the table or
indexes before Alembic reaches this revision.
"""

import sqlalchemy as sa

from alembic import op

revision = "b4c5d6e7f8a9"
down_revision = "a9b8c7d6e5f4"
branch_labels = None
depends_on = None

TABLE = "budget_policies"

_INDEXES: tuple[tuple[str, list[str], bool], ...] = (
    (f"ix_{TABLE}_id", ["id"], False),
    (f"ix_{TABLE}_org_id", ["org_id"], False),
    (f"ix_{TABLE}_api_key_id", ["api_key_id"], False),
    (f"ix_{TABLE}_model", ["model"], False),
    (f"ix_{TABLE}_enabled", ["enabled"], False),
)

_USAGE_INDEXES: tuple[tuple[str, list[str]], ...] = (
    ("ix_usage_records_org_created_at", ["org_id", "created_at"]),
    ("ix_usage_records_key_created_at", ["api_key_id", "created_at"]),
)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE not in set(inspector.get_table_names()):
        op.create_table(
            TABLE,
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("org_id", sa.Integer(), nullable=True),
            sa.Column("api_key_id", sa.Integer(), nullable=True),
            sa.Column("model", sa.String(length=120), nullable=True),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column("period", sa.String(length=16), nullable=False),
            sa.Column("token_limit", sa.Integer(), nullable=True),
            sa.Column("cost_limit_usd", sa.Float(), nullable=True),
            sa.Column("soft_threshold_percent", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("last_soft_alert_period", sa.String(length=32), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        existing_indexes: set[str] = set()
    else:
        existing_indexes = {item["name"] for item in inspector.get_indexes(TABLE)}
    for name, columns, unique in _INDEXES:
        if name not in existing_indexes:
            op.create_index(name, TABLE, columns, unique=unique)

    if "usage_records" in set(inspector.get_table_names()):
        usage_indexes = {item["name"] for item in inspector.get_indexes("usage_records")}
        for name, columns in _USAGE_INDEXES:
            if name not in usage_indexes:
                op.create_index(name, "usage_records", columns)


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE in set(inspector.get_table_names()):
        existing_indexes = {item["name"] for item in inspector.get_indexes(TABLE)}
        for name, _columns, _unique in reversed(_INDEXES):
            if name in existing_indexes:
                op.drop_index(name, table_name=TABLE)
        op.drop_table(TABLE)
    if "usage_records" in set(inspector.get_table_names()):
        existing_usage = {item["name"] for item in inspector.get_indexes("usage_records")}
        for name, _columns in reversed(_USAGE_INDEXES):
            if name in existing_usage:
                op.drop_index(name, table_name="usage_records")
