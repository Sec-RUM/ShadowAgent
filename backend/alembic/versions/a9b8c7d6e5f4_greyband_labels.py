"""grey-band data loop: human labels for Monitored intercept events

Revision ID: a9b8c7d6e5f4
Revises: f1a2b3c4d5e6
Create Date: 2026-12-31

Adds ``greyband_labels`` (one row per labeled ``Monitored`` intercept event).
``text_excerpt`` stores the already-redacted prompt copy per the deployment's
``SHADOW_AGENT_LOG_REDACT`` policy. Idempotent: ``init_database()``'s
``create_all`` may have created the table before Alembic reaches this
revision.
"""

import sqlalchemy as sa

from alembic import op

revision = "a9b8c7d6e5f4"
down_revision = "f1a2b3c4d5e6"
branch_labels = None
depends_on = None

TABLE = "greyband_labels"

_INDEXES: tuple[tuple[str, list[str], bool], ...] = (
    (f"ix_{TABLE}_id", ["id"], False),
    (f"ix_{TABLE}_org_id", ["org_id"], False),
    (f"ix_{TABLE}_request_id", ["request_id"], False),
    (f"ix_{TABLE}_human_label", ["human_label"], False),
    (f"ix_{TABLE}_created_at", ["created_at"], False),
    ("uq_greyband_label_event", ["intercept_log_id"], True),
)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE not in set(inspector.get_table_names()):
        op.create_table(
            TABLE,
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("org_id", sa.Integer(), nullable=True),
            sa.Column("intercept_log_id", sa.Integer(), nullable=False),
            sa.Column("request_id", sa.String(length=96), nullable=False),
            sa.Column("score", sa.Float(), nullable=False),
            sa.Column("language", sa.String(length=16), nullable=False),
            sa.Column("text_excerpt", sa.Text(), nullable=False),
            sa.Column("human_label", sa.String(length=16), nullable=False),
            sa.Column("labeled_by", sa.String(length=128), nullable=False),
            sa.Column("note", sa.Text(), nullable=False),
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


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if TABLE not in set(inspector.get_table_names()):
        return
    existing_indexes = {item["name"] for item in inspector.get_indexes(TABLE)}
    for name, _columns, _unique in reversed(_INDEXES):
        if name in existing_indexes:
            op.drop_index(name, table_name=TABLE)
    op.drop_table(TABLE)
