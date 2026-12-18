#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Bring the links between an asset and an IOC back within the asset's case.

An asset and its IOCs are in the same case everywhere in IRIS, and the
reads now only show the IOCs of the asset's case. `ioc_asset_link` can
still hold links from an asset to an IOC outside its case:

- IRIS before 2.4 kept one IOC per type and value, shared by every case
  it was seen in. Migration 3715d4fac4de gave each case its own copy, but
  moved every asset link of a shared IOC onto the copy it made, and left
  on the original the links of a case that already had its own: assets
  kept pointing at the same IOC in another case.
- Until the links were checked, a user with write access to a case could
  link its assets to any IOC by id (an asset's `ioc_links`, an event's
  `event_sync_iocs_assets`) and read that IOC back through the asset.
- Merging an alert already escalated moves its IOCs to the new case,
  leaving the first case's assets linked to them.

Each link from an asset of a case to an IOC of another case, or of no
case, is re-pointed to the IOC of the asset's case with the same type
and value (the lowest id if several), so the analysts' links are kept.
When the asset is already linked to that IOC, the link is a duplicate and
is removed. When the case has no such IOC, the link is removed.

No link is lost: each one re-pointed or removed is kept as it was in
`migration_link_backup` (see app.alembic.links_within_their_case), so an
install can tell whether the flaw was used, and the downgrade puts it
back.

The links of an asset without a case (an alert's) are left alone.

Idempotent: once run, no link of a case's asset leaves its case.

Revision ID: 70c2c637f940
Revises: e7c3a9d2f5b1
Create Date: 2026-12-18
"""
from alembic import op

from app.alembic.alembic_utils import _has_table
from app.alembic.links_within_their_case import links_bring_within_their_case
from app.alembic.links_within_their_case import links_restore
from app.alembic.links_within_their_case import links_statements


revision = '70c2c637f940'
down_revision = 'e7c3a9d2f5b1'
branch_labels = None
depends_on = None

_IOC_ASSET_LINKS = links_statements(
    revision, 'ioc_asset_link', 'ioc_asset_link_id',
    owner_id='asset_id', owner_table='case_assets',
    linked_id='ioc_id', linked_table='ioc', same=('ioc_type_id', 'ioc_value'),
    references=(('asset_id', 'case_assets'), ('ioc_id', 'ioc')),
    name='IOC-asset', owner_kind='asset', linked_kind='IOC', same_what='type and value'
)


def upgrade():
    if _has_table('ioc_asset_link'):
        links_bring_within_their_case(op.get_bind(), [_IOC_ASSET_LINKS])


def downgrade():
    if _has_table('ioc_asset_link'):
        links_restore(op.get_bind(), [_IOC_ASSET_LINKS])
