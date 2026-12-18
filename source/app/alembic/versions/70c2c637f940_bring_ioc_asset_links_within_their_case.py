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
is removed. When the case has no such IOC, the link is removed and
logged (the link, the asset and its case, the IOC and its case), so an
install can tell whether the flaw was used.

The links of an asset without a case (an alert's) are left alone.

Idempotent: once run, no link of a case's asset leaves its case.

Revision ID: 70c2c637f940
Revises: e7c3a9d2f5b1
Create Date: 2026-12-18
"""
import logging

from alembic import op
from sqlalchemy import text

from app.alembic.alembic_utils import _has_table


revision = '70c2c637f940'
down_revision = 'e7c3a9d2f5b1'
branch_labels = None
depends_on = None

_log = logging.getLogger('alembic.runtime.migration')

# Each link leaving its asset's case, with the IOC of the asset's case of
# the same type and value (`own_ioc_id`, NULL without one) and whether
# the asset is already linked to such an IOC (`own_linked`)
_LINKS_ACROSS_CASES = text(
    'SELECT link.ioc_asset_link_id, link.asset_id, asset.case_id AS asset_case_id, '
    'link.ioc_id, ioc.case_id AS ioc_case_id, '
    'min(own.ioc_id) AS own_ioc_id, '
    'bool_or(own_link.ioc_asset_link_id IS NOT NULL) AS own_linked '
    'FROM ioc_asset_link AS link '
    'JOIN case_assets AS asset ON asset.asset_id = link.asset_id '
    'JOIN ioc ON ioc.ioc_id = link.ioc_id '
    'LEFT JOIN ioc AS own ON own.case_id = asset.case_id '
    'AND own.ioc_type_id IS NOT DISTINCT FROM ioc.ioc_type_id '
    'AND own.ioc_value IS NOT DISTINCT FROM ioc.ioc_value '
    'LEFT JOIN ioc_asset_link AS own_link ON own_link.asset_id = link.asset_id '
    'AND own_link.ioc_id = own.ioc_id '
    'WHERE asset.case_id IS NOT NULL '
    'AND ioc.case_id IS DISTINCT FROM asset.case_id '
    'GROUP BY link.ioc_asset_link_id, link.asset_id, asset.case_id, link.ioc_id, ioc.case_id '
    'ORDER BY link.ioc_asset_link_id'
)

_REPOINT_LINKS = text(
    'UPDATE ioc_asset_link AS link SET ioc_id = moved.ioc_id '
    'FROM unnest(CAST(:link_ids AS integer[]), CAST(:ioc_ids AS integer[])) AS moved(link_id, ioc_id) '
    'WHERE link.ioc_asset_link_id = moved.link_id'
)

_DELETE_LINKS = text(
    'DELETE FROM ioc_asset_link WHERE ioc_asset_link_id = ANY(CAST(:link_ids AS integer[]))'
)


def upgrade():
    if not _has_table('ioc_asset_link'):
        return

    bind = op.get_bind()
    links = bind.execute(_LINKS_ACROSS_CASES).fetchall()
    if not links:
        return

    repointed = {}
    repointed_pairs = set()
    duplicates = []
    removed = []
    for link in links:
        pair = (link.asset_id, link.own_ioc_id)
        if link.own_ioc_id is None:
            removed.append(link)
        elif link.own_linked or pair in repointed_pairs:
            duplicates.append(link.ioc_asset_link_id)
        else:
            repointed[link.ioc_asset_link_id] = link.own_ioc_id
            repointed_pairs.add(pair)

    if repointed:
        bind.execute(_REPOINT_LINKS, {
            'link_ids': list(repointed),
            'ioc_ids': list(repointed.values())
        })

    for link in removed:
        ioc_case = f'case {link.ioc_case_id}' if link.ioc_case_id is not None else 'no case'
        _log.warning(
            f'Removing IOC-asset link {link.ioc_asset_link_id} across cases: '
            f'asset {link.asset_id} of case {link.asset_case_id}, IOC {link.ioc_id} of {ioc_case}; '
            f'the asset\'s case has no IOC of that type and value'
        )

    deleted = duplicates + [link.ioc_asset_link_id for link in removed]
    if deleted:
        bind.execute(_DELETE_LINKS, {'link_ids': deleted})

    _log.warning(
        f'IOC-asset links across cases: {len(repointed)} re-pointed to the IOC of the asset\'s case '
        f'with the same type and value, {len(duplicates)} removed as duplicates, '
        f'{len(removed)} removed'
    )


def downgrade():
    # No-op: the former targets are not kept; the removed links are logged
    pass
