"""Sentinel RUM (Real User Monitoring): applications, ingestion keys, application members, JavaScript error groups
and source maps (docs/SENTINEL_RUM_ARCHITECTURE.md). Browser events are stored in ClickHouse (rum_events).

Revision ID: 0046
Revises: 0045
Create Date: 2026-12-20 10:00:00.000000

Additive: new tables only. No existing table or row changes.
"""
from alembic import op
import sqlalchemy as sa


revision = '0046'
down_revision = '0045'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'rum_applications',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('app_key', sa.String(40), nullable=False, unique=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('environments', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('allowed_origins', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('sample_rate', sa.Float(), nullable=False, server_default='1'),
        sa.Column('error_sample_rate', sa.Float(), nullable=False, server_default='1'),
        sa.Column('privacy', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('retention_days', sa.Integer(), nullable=False, server_default='30'),
        sa.Column('url_groups', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('thresholds', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('created_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        'rum_keys',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(), sa.ForeignKey('rum_applications.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(64), nullable=False, server_default=''),
        sa.Column('prefix', sa.String(12), nullable=False, server_default=''),
        sa.Column('key_hash', sa.String(64), nullable=False, unique=True),
        sa.Column('created_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_rum_keys_app_id', 'rum_keys', ['app_id'])
    op.create_table(
        'rum_members',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(), sa.ForeignKey('rum_applications.id', ondelete='CASCADE'), nullable=False),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('role', sa.String(16), nullable=False, server_default='viewer'),
        sa.UniqueConstraint('app_id', 'user_id', name='uq_rum_member'),
    )
    op.create_index('ix_rum_members_app_id', 'rum_members', ['app_id'])
    op.create_index('ix_rum_members_user_id', 'rum_members', ['user_id'])
    op.create_table(
        'rum_error_groups',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(), sa.ForeignKey('rum_applications.id', ondelete='CASCADE'), nullable=False),
        sa.Column('fingerprint', sa.String(64), nullable=False),
        sa.Column('kind', sa.String(32), nullable=False, server_default='error'),
        sa.Column('message', sa.Text(), nullable=False, server_default=''),
        sa.Column('source', sa.String(512), nullable=False, server_default=''),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('count', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('status', sa.String(16), nullable=False, server_default='open'),
        sa.Column('last_release', sa.String(128), nullable=False, server_default=''),
        sa.Column('sample_stack', sa.Text(), nullable=False, server_default=''),
        sa.Column('updated_by', sa.String(64), nullable=False, server_default=''),
        sa.UniqueConstraint('app_id', 'fingerprint', name='uq_rum_error_group'),
    )
    op.create_index('ix_rum_error_groups_app_id', 'rum_error_groups', ['app_id'])
    op.create_index('ix_rum_error_groups_last_seen', 'rum_error_groups', ['last_seen'])
    op.create_table(
        'rum_sourcemaps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(), sa.ForeignKey('rum_applications.id', ondelete='CASCADE'), nullable=False),
        sa.Column('release', sa.String(128), nullable=False),
        sa.Column('file_url', sa.String(512), nullable=False),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('size', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('uploaded_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('uploaded_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('app_id', 'release', 'file_url', name='uq_rum_sourcemap'),
    )
    op.create_index('ix_rum_sourcemaps_app_id', 'rum_sourcemaps', ['app_id'])


def downgrade() -> None:
    for t in ('rum_sourcemaps', 'rum_error_groups', 'rum_members', 'rum_keys', 'rum_applications'):
        op.drop_table(t)
