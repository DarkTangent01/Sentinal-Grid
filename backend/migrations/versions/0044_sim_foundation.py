"""Sentinel SIM (infrastructure management) foundation: regions, sites, locations, manufacturers, device roles, device
types and their component templates, devices, tags, custom fields and object change history; users.sim_roles
(docs/SIM_ARCHITECTURE.md)

Revision ID: 0044
Revises: 0043
Create Date: 2026-12-18 09:00:00.000000

Additive: new tables and one defaulted column on users. No existing data changes: no account gains SIM roles, and the
NMS device and firewall tables are only referenced (ON DELETE SET NULL), never altered.
"""
from alembic import op
import sqlalchemy as sa


revision = '0044'
down_revision = '0043'
branch_labels = None
depends_on = None


def _ts():
    return [sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())]


def upgrade() -> None:
    with op.batch_alter_table('users') as b:
        b.add_column(sa.Column('sim_roles', sa.JSON(), nullable=False, server_default='[]'))

    op.create_table(
        'sim_regions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('parent_id', sa.Integer(), sa.ForeignKey('sim_regions.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        *_ts(),
    )
    op.create_index('ix_sim_regions_parent_id', 'sim_regions', ['parent_id'])

    op.create_table(
        'sim_sites',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('region_id', sa.Integer(), sa.ForeignKey('sim_regions.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('facility', sa.String(128), nullable=False, server_default=''),
        sa.Column('time_zone', sa.String(64), nullable=False, server_default=''),
        sa.Column('physical_address', sa.Text(), nullable=False, server_default=''),
        sa.Column('latitude', sa.Float(), nullable=True),
        sa.Column('longitude', sa.Float(), nullable=True),
        sa.Column('contact_name', sa.String(128), nullable=False, server_default=''),
        sa.Column('contact_phone', sa.String(64), nullable=False, server_default=''),
        sa.Column('contact_email', sa.String(255), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('custom_fields', sa.JSON(), nullable=False, server_default='{}'),
        *_ts(),
        sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_sim_sites_region_id', 'sim_sites', ['region_id'])

    op.create_table(
        'sim_locations',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('parent_id', sa.Integer(), sa.ForeignKey('sim_locations.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False, server_default='room'),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        *_ts(),
        sa.UniqueConstraint('site_id', 'parent_id', 'name', name='uq_sim_location'),
    )
    op.create_index('ix_sim_locations_site_id', 'sim_locations', ['site_id'])
    op.create_index('ix_sim_locations_parent_id', 'sim_locations', ['parent_id'])

    op.create_table(
        'sim_manufacturers',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        *_ts(),
    )
    op.create_table(
        'sim_device_roles',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('category', sa.String(32), nullable=False, server_default='other'),
        sa.Column('color', sa.String(7), nullable=False, server_default='#64748b'),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        *_ts(),
    )
    op.create_table(
        'sim_device_types',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('manufacturer_id', sa.Integer(), sa.ForeignKey('sim_manufacturers.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('model', sa.String(128), nullable=False),
        sa.Column('slug', sa.String(160), nullable=False, unique=True),
        sa.Column('part_number', sa.String(128), nullable=False, server_default=''),
        sa.Column('u_height', sa.Float(), nullable=False, server_default='1'),
        sa.Column('is_full_depth', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('platform', sa.String(64), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        *_ts(),
        sa.UniqueConstraint('manufacturer_id', 'model', name='uq_sim_device_type'),
    )
    op.create_index('ix_sim_device_types_manufacturer_id', 'sim_device_types', ['manufacturer_id'])
    op.create_table(
        'sim_component_templates',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('device_type_id', sa.Integer(), sa.ForeignKey('sim_device_types.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('type', sa.String(32), nullable=False, server_default=''),
        sa.Column('mgmt_only', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.UniqueConstraint('device_type_id', 'kind', 'name', name='uq_sim_component_template'),
    )
    op.create_index('ix_sim_component_templates_device_type_id', 'sim_component_templates', ['device_type_id'])

    op.create_table(
        'sim_devices',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('hostname', sa.String(255), nullable=False, server_default=''),
        sa.Column('primary_ip', sa.String(64), nullable=False, server_default=''),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('location_id', sa.Integer(), sa.ForeignKey('sim_locations.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('device_type_id', sa.Integer(), sa.ForeignKey('sim_device_types.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('role_id', sa.Integer(), sa.ForeignKey('sim_device_roles.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('parent_id', sa.Integer(), sa.ForeignKey('sim_devices.id', ondelete='SET NULL'), nullable=True),
        sa.Column('serial', sa.String(128), nullable=False, server_default=''),
        sa.Column('asset_tag', sa.String(64), nullable=True, unique=True),
        sa.Column('hardware_revision', sa.String(64), nullable=False, server_default=''),
        sa.Column('firmware', sa.String(128), nullable=False, server_default=''),
        sa.Column('os', sa.String(64), nullable=False, server_default=''),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('lifecycle', sa.String(16), nullable=False, server_default='in_service'),
        sa.Column('owner', sa.String(128), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('custom_fields', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('rack', sa.String(64), nullable=False, server_default=''),
        sa.Column('rack_position', sa.Float(), nullable=True),
        sa.Column('rack_face', sa.String(8), nullable=False, server_default=''),
        sa.Column('nms_device_id', sa.Integer(), sa.ForeignKey('switches.id', ondelete='SET NULL'), nullable=True, unique=True),
        sa.Column('firewall_id', sa.Integer(), sa.ForeignKey('firewalls.id', ondelete='SET NULL'), nullable=True, unique=True),
        sa.Column('last_discovered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_synced_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_by', sa.String(64), nullable=False, server_default=''),
        *_ts(),
        sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
    )
    for col in ('site_id', 'location_id', 'device_type_id', 'role_id', 'parent_id', 'status', 'serial'):
        op.create_index(f'ix_sim_devices_{col}', 'sim_devices', [col])

    op.create_table(
        'sim_tags',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(64), nullable=False, unique=True),
        sa.Column('slug', sa.String(64), nullable=False, unique=True),
        sa.Column('color', sa.String(7), nullable=False, server_default='#64748b'),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        *_ts(),
    )
    op.create_table(
        'sim_tag_assignments',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('tag_id', sa.Integer(), sa.ForeignKey('sim_tags.id', ondelete='CASCADE'), nullable=False),
        sa.Column('object_type', sa.String(32), nullable=False),
        sa.Column('object_id', sa.Integer(), nullable=False),
        sa.UniqueConstraint('tag_id', 'object_type', 'object_id', name='uq_sim_tag_assignment'),
    )
    op.create_index('ix_sim_tag_assignments_tag_id', 'sim_tag_assignments', ['tag_id'])
    op.create_index('ix_sim_tag_assignments_object', 'sim_tag_assignments', ['object_type', 'object_id'])

    op.create_table(
        'sim_custom_fields',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('object_type', sa.String(32), nullable=False),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('label', sa.String(128), nullable=False, server_default=''),
        sa.Column('type', sa.String(16), nullable=False, server_default='text'),
        sa.Column('choices', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('required', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        *_ts(),
        sa.UniqueConstraint('object_type', 'name', name='uq_sim_custom_field'),
    )

    op.create_table(
        'sim_changes',
        sa.Column('id', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), primary_key=True),
        sa.Column('ts', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('username', sa.String(64), nullable=False),
        sa.Column('action', sa.String(16), nullable=False),
        sa.Column('object_type', sa.String(32), nullable=False),
        sa.Column('object_id', sa.Integer(), nullable=False),
        sa.Column('object_repr', sa.String(255), nullable=False, server_default=''),
        sa.Column('changes', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('request_id', sa.String(64), nullable=False, server_default=''),
    )
    op.create_index('ix_sim_changes_ts', 'sim_changes', ['ts'])
    op.create_index('ix_sim_changes_object', 'sim_changes', ['object_type', 'object_id'])


def downgrade() -> None:
    for t in ('sim_changes', 'sim_custom_fields', 'sim_tag_assignments', 'sim_tags', 'sim_devices', 'sim_component_templates',
              'sim_device_types', 'sim_device_roles', 'sim_manufacturers', 'sim_locations', 'sim_sites', 'sim_regions'):
        op.drop_table(t)
    with op.batch_alter_table('users') as b:
        b.drop_column('sim_roles')
