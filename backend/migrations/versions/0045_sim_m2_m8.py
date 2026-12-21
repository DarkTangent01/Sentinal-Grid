"""Sentinel SIM M2-M8: tenants, VRFs, VLAN groups and VLANs, prefixes and IP addresses, device interfaces, ports and
hardware items, cables, providers and circuits, racks, power panels and feeds, discovery jobs and runs, and the
reconciliation queue; sim_devices.rack_id (docs/SIM_ARCHITECTURE.md)

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-18 13:00:00.000000

Additive: new tables plus one nullable column on sim_devices (a SIM table). No existing data changes; the free-text
sim_devices.rack value is kept as it is.
"""
from alembic import op
import sqlalchemy as sa


revision = '0045'
down_revision = '0044'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'sim_discovery_jobs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('interval_minutes', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('site_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('device_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('collect', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_discovery_jobs_next_run_at', 'sim_discovery_jobs', ['next_run_at'])

    op.create_table(
        'sim_providers',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('account', sa.String(64), nullable=False, server_default=''),
        sa.Column('portal_url', sa.String(255), nullable=False, server_default=''),
        sa.Column('noc_contact', sa.Text(), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        'sim_tenants',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        'sim_circuits',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('cid', sa.String(100), nullable=False),
        sa.Column('provider_id', sa.Integer(), sa.ForeignKey('sim_providers.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('type', sa.String(64), nullable=False, server_default=''),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('commit_rate_kbps', sa.Integer(), nullable=True),
        sa.Column('install_date', sa.String(10), nullable=False, server_default=''),
        sa.Column('termination_date', sa.String(10), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('provider_id', 'cid', name='uq_sim_circuit'),
    )
    op.create_index('ix_sim_circuits_provider_id', 'sim_circuits', ['provider_id'])
    op.create_index('ix_sim_circuits_tenant_id', 'sim_circuits', ['tenant_id'])

    op.create_table(
        'sim_discovery_runs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('job_id', sa.Integer(), sa.ForeignKey('sim_discovery_jobs.id', ondelete='SET NULL'), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='running'),
        sa.Column('trigger', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('requested_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('stats', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('error', sa.Text(), nullable=False, server_default=''),
    )
    op.create_index('ix_sim_discovery_runs_job_id', 'sim_discovery_runs', ['job_id'])
    op.create_index('ix_sim_discovery_runs_started_at', 'sim_discovery_runs', ['started_at'])

    op.create_table(
        'sim_vrfs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False, unique=True),
        sa.Column('rd', sa.String(32), nullable=True, unique=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('enforce_unique', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_vrfs_tenant_id', 'sim_vrfs', ['tenant_id'])

    op.create_table(
        'sim_circuit_terminations',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('circuit_id', sa.Integer(), sa.ForeignKey('sim_circuits.id', ondelete='CASCADE'), nullable=False),
        sa.Column('term_side', sa.String(1), nullable=False),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('port_speed_kbps', sa.Integer(), nullable=True),
        sa.Column('xconnect_id', sa.String(64), nullable=False, server_default=''),
        sa.Column('pp_info', sa.String(128), nullable=False, server_default=''),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.UniqueConstraint('circuit_id', 'term_side', name='uq_sim_circuit_term'),
    )
    op.create_index('ix_sim_circuit_terminations_circuit_id', 'sim_circuit_terminations', ['circuit_id'])
    op.create_index('ix_sim_circuit_terminations_site_id', 'sim_circuit_terminations', ['site_id'])

    op.create_table(
        'sim_vlan_groups',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('slug', sa.String(128), nullable=False, unique=True),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('min_vid', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('max_vid', sa.Integer(), nullable=False, server_default='4094'),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_vlan_groups_site_id', 'sim_vlan_groups', ['site_id'])

    op.create_table(
        'sim_power_panels',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('location_id', sa.Integer(), sa.ForeignKey('sim_locations.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('site_id', 'name', name='uq_sim_power_panel'),
    )
    op.create_index('ix_sim_power_panels_location_id', 'sim_power_panels', ['location_id'])
    op.create_index('ix_sim_power_panels_site_id', 'sim_power_panels', ['site_id'])

    op.create_table(
        'sim_racks',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('location_id', sa.Integer(), sa.ForeignKey('sim_locations.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('facility_id', sa.String(64), nullable=False, server_default=''),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('role', sa.String(64), nullable=False, server_default=''),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('u_height', sa.Integer(), nullable=False, server_default='42'),
        sa.Column('desc_units', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('width', sa.Integer(), nullable=False, server_default='19'),
        sa.Column('serial', sa.String(64), nullable=False, server_default=''),
        sa.Column('asset_tag', sa.String(64), nullable=True, unique=True),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('site_id', 'name', name='uq_sim_rack'),
    )
    op.create_index('ix_sim_racks_location_id', 'sim_racks', ['location_id'])
    op.create_index('ix_sim_racks_site_id', 'sim_racks', ['site_id'])
    op.create_index('ix_sim_racks_tenant_id', 'sim_racks', ['tenant_id'])

    op.create_table(
        'sim_vlans',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('vid', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(128), nullable=False, server_default=''),
        sa.Column('group_id', sa.Integer(), sa.ForeignKey('sim_vlan_groups.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('role', sa.String(64), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('group_id', 'vid', name='uq_sim_vlan_group_vid'),
    )
    op.create_index('ix_sim_vlans_group_id', 'sim_vlans', ['group_id'])
    op.create_index('ix_sim_vlans_site_id', 'sim_vlans', ['site_id'])
    op.create_index('ix_sim_vlans_tenant_id', 'sim_vlans', ['tenant_id'])
    op.create_index('ix_sim_vlans_vid', 'sim_vlans', ['vid'])

    op.create_table(
        'sim_power_feeds',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('panel_id', sa.Integer(), sa.ForeignKey('sim_power_panels.id', ondelete='RESTRICT'), nullable=False),
        sa.Column('rack_id', sa.Integer(), sa.ForeignKey('sim_racks.id', ondelete='SET NULL'), nullable=True),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('type', sa.String(16), nullable=False, server_default='primary'),
        sa.Column('supply', sa.String(4), nullable=False, server_default='ac'),
        sa.Column('phase', sa.String(8), nullable=False, server_default='single'),
        sa.Column('voltage', sa.Integer(), nullable=False, server_default='230'),
        sa.Column('amperage', sa.Integer(), nullable=False, server_default='16'),
        sa.Column('max_utilization', sa.Integer(), nullable=False, server_default='80'),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('panel_id', 'name', name='uq_sim_power_feed'),
    )
    op.create_index('ix_sim_power_feeds_panel_id', 'sim_power_feeds', ['panel_id'])
    op.create_index('ix_sim_power_feeds_rack_id', 'sim_power_feeds', ['rack_id'])

    op.create_table(
        'sim_prefixes',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('prefix', sa.String(64), nullable=False),
        sa.Column('family', sa.Integer(), nullable=False, server_default='4'),
        sa.Column('prefix_length', sa.Integer(), nullable=False),
        sa.Column('vrf_id', sa.Integer(), sa.ForeignKey('sim_vrfs.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('site_id', sa.Integer(), sa.ForeignKey('sim_sites.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('vlan_id', sa.Integer(), sa.ForeignKey('sim_vlans.id', ondelete='SET NULL'), nullable=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('role', sa.String(64), nullable=False, server_default=''),
        sa.Column('is_pool', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('mark_utilized', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_prefixes_site_id', 'sim_prefixes', ['site_id'])
    op.create_index('ix_sim_prefixes_tenant_id', 'sim_prefixes', ['tenant_id'])
    op.create_index('ix_sim_prefixes_vlan_id', 'sim_prefixes', ['vlan_id'])
    op.create_index('ix_sim_prefixes_vrf_id', 'sim_prefixes', ['vrf_id'])
    op.create_index('ix_sim_prefixes_vrf_prefix', 'sim_prefixes', ['vrf_id', 'prefix'])

    op.create_table(
        'sim_interfaces',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('device_id', sa.Integer(), sa.ForeignKey('sim_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('label', sa.String(64), nullable=False, server_default=''),
        sa.Column('type', sa.String(32), nullable=False, server_default=''),
        sa.Column('kind', sa.String(16), nullable=False, server_default='physical'),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('mgmt_only', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('mtu', sa.Integer(), nullable=True),
        sa.Column('speed_mbps', sa.Integer(), nullable=True),
        sa.Column('mac', sa.String(17), nullable=False, server_default=''),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.Column('mode', sa.String(16), nullable=False, server_default=''),
        sa.Column('untagged_vlan_id', sa.Integer(), sa.ForeignKey('sim_vlans.id', ondelete='SET NULL'), nullable=True),
        sa.Column('tagged_vlans', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('lag_id', sa.Integer(), sa.ForeignKey('sim_interfaces.id', ondelete='SET NULL'), nullable=True),
        sa.Column('nms_ifindex', sa.BigInteger(), nullable=True),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('device_id', 'name', name='uq_sim_interface'),
    )
    op.create_index('ix_sim_interfaces_device_id', 'sim_interfaces', ['device_id'])
    op.create_index('ix_sim_interfaces_lag_id', 'sim_interfaces', ['lag_id'])
    op.create_index('ix_sim_interfaces_untagged_vlan_id', 'sim_interfaces', ['untagged_vlan_id'])

    op.create_table(
        'sim_inventory_items',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('device_id', sa.Integer(), sa.ForeignKey('sim_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False, server_default='other'),
        sa.Column('part_id', sa.String(128), nullable=False, server_default=''),
        sa.Column('serial', sa.String(128), nullable=False, server_default=''),
        sa.Column('hw_revision', sa.String(64), nullable=False, server_default=''),
        sa.Column('sw_revision', sa.String(128), nullable=False, server_default=''),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_inventory_items_device_id', 'sim_inventory_items', ['device_id'])
    op.create_index('ix_sim_inventory_items_serial', 'sim_inventory_items', ['serial'])

    op.create_table(
        'sim_ports',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('device_id', sa.Integer(), sa.ForeignKey('sim_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('type', sa.String(32), nullable=False, server_default=''),
        sa.Column('maximum_draw', sa.Integer(), nullable=True),
        sa.Column('allocated_draw', sa.Integer(), nullable=True),
        sa.Column('power_feed_id', sa.Integer(), sa.ForeignKey('sim_power_feeds.id', ondelete='SET NULL'), nullable=True),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('device_id', 'kind', 'name', name='uq_sim_port'),
    )
    op.create_index('ix_sim_ports_device_id', 'sim_ports', ['device_id'])
    op.create_index('ix_sim_ports_power_feed_id', 'sim_ports', ['power_feed_id'])

    op.create_table(
        'sim_recon_changes',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('run_id', sa.Integer(), sa.ForeignKey('sim_discovery_runs.id', ondelete='SET NULL'), nullable=True),
        sa.Column('device_id', sa.Integer(), sa.ForeignKey('sim_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('object_type', sa.String(32), nullable=False),
        sa.Column('object_id', sa.Integer(), nullable=True),
        sa.Column('action', sa.String(16), nullable=False),
        sa.Column('key', sa.String(255), nullable=False),
        sa.Column('current', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('observed', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('summary', sa.String(255), nullable=False, server_default=''),
        sa.Column('fingerprint', sa.String(64), nullable=False),
        sa.Column('status', sa.String(16), nullable=False, server_default='pending'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('decided_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('note', sa.String(255), nullable=False, server_default=''),
        sa.Column('error', sa.String(255), nullable=False, server_default=''),
    )
    op.create_index('ix_sim_recon_changes_created_at', 'sim_recon_changes', ['created_at'])
    op.create_index('ix_sim_recon_changes_device_id', 'sim_recon_changes', ['device_id'])
    op.create_index('ix_sim_recon_changes_fingerprint', 'sim_recon_changes', ['fingerprint'])
    op.create_index('ix_sim_recon_changes_run_id', 'sim_recon_changes', ['run_id'])
    op.create_index('ix_sim_recon_status_device', 'sim_recon_changes', ['status', 'device_id'])

    op.create_table(
        'sim_cables',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('a_interface_id', sa.Integer(), sa.ForeignKey('sim_interfaces.id', ondelete='CASCADE'), nullable=False, unique=True),
        sa.Column('b_interface_id', sa.Integer(), sa.ForeignKey('sim_interfaces.id', ondelete='CASCADE'), nullable=True, unique=True),
        sa.Column('b_termination_id', sa.Integer(), sa.ForeignKey('sim_circuit_terminations.id', ondelete='CASCADE'), nullable=True, unique=True),
        sa.Column('label', sa.String(64), nullable=False, server_default=''),
        sa.Column('type', sa.String(16), nullable=False, server_default=''),
        sa.Column('status', sa.String(16), nullable=False, server_default='connected'),
        sa.Column('color', sa.String(7), nullable=False, server_default=''),
        sa.Column('length', sa.Float(), nullable=True),
        sa.Column('length_unit', sa.String(4), nullable=False, server_default='m'),
        sa.Column('description', sa.String(255), nullable=False, server_default=''),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        'sim_ip_addresses',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('address', sa.String(64), nullable=False),
        sa.Column('host', sa.String(45), nullable=False),
        sa.Column('family', sa.Integer(), nullable=False, server_default='4'),
        sa.Column('vrf_id', sa.Integer(), sa.ForeignKey('sim_vrfs.id', ondelete='RESTRICT'), nullable=True),
        sa.Column('tenant_id', sa.Integer(), sa.ForeignKey('sim_tenants.id', ondelete='SET NULL'), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('role', sa.String(16), nullable=False, server_default=''),
        sa.Column('interface_id', sa.Integer(), sa.ForeignKey('sim_interfaces.id', ondelete='SET NULL'), nullable=True),
        sa.Column('dns_name', sa.String(255), nullable=False, server_default=''),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column('source', sa.String(16), nullable=False, server_default='manual'),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_sim_ip_addresses_host', 'sim_ip_addresses', ['host'])
    op.create_index('ix_sim_ip_addresses_interface_id', 'sim_ip_addresses', ['interface_id'])
    op.create_index('ix_sim_ip_addresses_tenant_id', 'sim_ip_addresses', ['tenant_id'])
    op.create_index('ix_sim_ip_addresses_vrf_host', 'sim_ip_addresses', ['vrf_id', 'host'])
    op.create_index('ix_sim_ip_addresses_vrf_id', 'sim_ip_addresses', ['vrf_id'])

    with op.batch_alter_table('sim_devices') as b:
        b.add_column(sa.Column('rack_id', sa.Integer(), nullable=True))
        b.create_foreign_key('fk_sim_devices_rack_id', 'sim_racks', ['rack_id'], ['id'], ondelete='SET NULL')
        b.create_index('ix_sim_devices_rack_id', ['rack_id'])


def downgrade() -> None:
    with op.batch_alter_table('sim_devices') as b:
        b.drop_index('ix_sim_devices_rack_id')
        b.drop_constraint('fk_sim_devices_rack_id', type_='foreignkey')
        b.drop_column('rack_id')
    for t in ('sim_ip_addresses', 'sim_cables', 'sim_recon_changes', 'sim_ports', 'sim_inventory_items', 'sim_interfaces', 'sim_prefixes', 'sim_power_feeds', 'sim_vlans', 'sim_racks', 'sim_power_panels', 'sim_vlan_groups', 'sim_circuit_terminations', 'sim_vrfs', 'sim_discovery_runs', 'sim_circuits', 'sim_tenants', 'sim_providers', 'sim_discovery_jobs'):
        op.drop_table(t)
