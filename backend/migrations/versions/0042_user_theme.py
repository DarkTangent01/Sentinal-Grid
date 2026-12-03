"""User interface theme preference (Day / Night / System), shared by Sentinel Grid and Sentinel NMS

Revision ID: 0042
Revises: 0041
Create Date: 2026-12-01 09:00:00.000000

Additive: one defaulted column. Downgrade removes it.
"""
from alembic import op
import sqlalchemy as sa


revision = '0042'
down_revision = '0041'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('theme', sa.String(8), nullable=False, server_default=''))


def downgrade() -> None:
    op.drop_column('users', 'theme')
