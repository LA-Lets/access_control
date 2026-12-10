"""add hierarchy level to roles"""

import sqlalchemy as sa

from alembic import op

revision = "0002_role_hierarchy_level"
down_revision = "0001_access_control"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "roles",
        sa.Column("level", sa.Integer(), server_default="0", nullable=False),
    )
    op.execute("UPDATE roles SET level = 100 WHERE lower(name) = 'acm administrator'")


def downgrade() -> None:
    op.drop_column("roles", "level")
