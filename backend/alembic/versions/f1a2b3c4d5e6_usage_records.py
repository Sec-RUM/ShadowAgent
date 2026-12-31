"""usage accounting: per-response token usage and estimated cost

Revision ID: f1a2b3c4d5e6
Revises: e7c12e691843
Create Date: 2026-12-31

Adds ``usage_records`` populated by ``app.usage.record_usage`` from successful
model responses. Only identifiers are stored (org, key id/prefix, endpoint,
model); prompts and completions are never written here. ``estimated_cost`` is
nullable on purpose: a model without a configured price is unknown, not free.

Idempotent by design: ``init_database()`` runs ``create_all`` against the
current models, so a database that started on a newer code version can already
contain this table before Alembic reaches this revision.
"""

import sqlalchemy as sa

from alembic import op

revision = "f1a2b3c4d5e6"
down_revision = "e7c12e691843"
branch_labels = None
depends_on = None

TABLE = "usage_records"

_INDEXES: tuple[tuple[str, list[str]], ...] = (
    (f"ix_{TABLE}_id", ["id"]),
    (f"ix_{TABLE}_org_id", ["org_id"]),
    (f"ix_{TABLE}_request_id", ["request_id"]),
    (f"ix_{TABLE}_api_key_id", ["api_key_id"]),
    (f"ix_{TABLE}_endpoint", ["endpoint"]),
    (f"ix_{TABLE}_model", ["model"]),
    (f"ix_{TABLE}_created_at", ["created_at"]),
)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE not in set(inspector.get_table_names()):
        op.create_table(
            TABLE,
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("org_id", sa.Integer(), nullable=True),
            sa.Column("request_id", sa.String(length=96), nullable=False),
            sa.Column("api_key_id", sa.Integer(), nullable=True),
            sa.Column("key_prefix", sa.String(length=64), nullable=False),
            sa.Column("endpoint", sa.String(length=32), nullable=False),
            sa.Column("model", sa.String(length=120), nullable=False),
            sa.Column("prompt_tokens", sa.Integer(), nullable=False),
            sa.Column("completion_tokens", sa.Integer(), nullable=False),
            sa.Column("total_tokens", sa.Integer(), nullable=False),
            sa.Column("estimated_cost", sa.Float(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        existing_indexes: set[str] = set()
    else:
        existing_indexes = {item["name"] for item in inspector.get_indexes(TABLE)}
    for name, columns in _INDEXES:
        if name not in existing_indexes:
            op.create_index(name, TABLE, columns)


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE not in set(inspector.get_table_names()):
        return
    existing_indexes = {item["name"] for item in inspector.get_indexes(TABLE)}
    for name, _columns in reversed(_INDEXES):
        if name in existing_indexes:
            op.drop_index(name, table_name=TABLE)
    op.drop_table(TABLE)
