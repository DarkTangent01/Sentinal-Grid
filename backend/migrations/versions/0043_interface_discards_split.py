"""Interface monitoring: inbound and outbound discards kept apart on the interface inventory row

Revision ID: 0043
Revises: 0042
Create Date: 2026-12-02 09:00:00.000000

Additive: two nullable columns (NULL = not reported by the device / no valid sample yet). The combined
`discards_delta` column stays and is still written, so existing readers keep working. No index change: every
interface query is by device (uq_switch_if and ix_switch_interfaces_present already lead with switch_id).
"""
from alembic import op
import sqlalchemy as sa


revision = '0043'
down_revision = '0042'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('switch_interfaces', sa.Column('in_discards_delta', sa.BigInteger(), nullable=True))
    op.add_column('switch_interfaces', sa.Column('out_discards_delta', sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column('switch_interfaces', 'out_discards_delta')
    op.drop_column('switch_interfaces', 'in_discards_delta')
