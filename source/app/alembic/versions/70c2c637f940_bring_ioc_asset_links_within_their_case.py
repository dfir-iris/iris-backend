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

# Set-based, so the time and memory stay flat with the number of links:
# the links leaving their asset's case are classified once, in a
# temporary table, then re-pointed and removed in one statement each.
_TABLE = 'ioc_asset_link_across_cases'

# Each link leaving its asset's case, with the IOC of the asset's case of
# the same type and value (`own_ioc_id`, NULL without one) and what to do
# with it (`action`): `removed` when the case has no such IOC; `duplicate`
# when the asset is already linked to such an IOC, or an earlier link of
# the asset is re-pointed to the same one; else `repointed`
_CLASSIFY_LINKS = text(
    f'CREATE TEMPORARY TABLE {_TABLE} ON COMMIT DROP AS '
    'WITH across AS ('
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
    'GROUP BY link.ioc_asset_link_id, link.asset_id, asset.case_id, link.ioc_id, ioc.case_id'
    ') '
    'SELECT across.*, CASE '
    "WHEN own_ioc_id IS NULL THEN 'removed' "
    'WHEN own_linked OR row_number() OVER ('
    'PARTITION BY asset_id, own_ioc_id ORDER BY ioc_asset_link_id) > 1 '
    "THEN 'duplicate' "
    "ELSE 'repointed' END AS action "
    'FROM across'
)

_ANALYZE = text(f'ANALYZE {_TABLE}')

_COUNT_LINKS = text(
    'SELECT count(*) AS total, '
    "count(*) FILTER (WHERE action = 'repointed') AS repointed, "
    "count(*) FILTER (WHERE action = 'duplicate') AS duplicates, "
    "count(*) FILTER (WHERE action = 'removed') AS removed "
    f'FROM {_TABLE}'
)

_REPOINT_LINKS = text(
    'UPDATE ioc_asset_link AS link SET ioc_id = across.own_ioc_id '
    f'FROM {_TABLE} AS across '
    'WHERE link.ioc_asset_link_id = across.ioc_asset_link_id '
    "AND across.action = 'repointed'"
)

# Streamed: logged one by one, never all held in memory
_REMOVED_LINKS = text(
    'SELECT ioc_asset_link_id, asset_id, asset_case_id, ioc_id, ioc_case_id '
    f'FROM {_TABLE} '
    "WHERE action = 'removed' "
    'ORDER BY ioc_asset_link_id'
).execution_options(stream_results=True, yield_per=1000)

_DELETE_LINKS = text(
    'DELETE FROM ioc_asset_link AS link '
    f'USING {_TABLE} AS across '
    'WHERE link.ioc_asset_link_id = across.ioc_asset_link_id '
    "AND across.action <> 'repointed'"
)

# Every migration runs in one transaction: dropped here, not at its end
_DROP_TABLE = text(f'DROP TABLE IF EXISTS {_TABLE}')


def upgrade():
    if not _has_table('ioc_asset_link'):
        return

    bind = op.get_bind()
    bind.execute(_CLASSIFY_LINKS)
    counts = bind.execute(_COUNT_LINKS).one()
    if counts.total:
        bind.execute(_ANALYZE)
        bind.execute(_REPOINT_LINKS)

        for link in bind.execute(_REMOVED_LINKS):
            ioc_case = f'case {link.ioc_case_id}' if link.ioc_case_id is not None else 'no case'
            _log.warning(
                f'Removing IOC-asset link {link.ioc_asset_link_id} across cases: '
                f'asset {link.asset_id} of case {link.asset_case_id}, IOC {link.ioc_id} of {ioc_case}; '
                f'the asset\'s case has no IOC of that type and value'
            )

        bind.execute(_DELETE_LINKS)

        _log.warning(
            f'IOC-asset links across cases: {counts.repointed} re-pointed to the IOC of the asset\'s case '
            f'with the same type and value, {counts.duplicates} removed as duplicates, '
            f'{counts.removed} removed'
        )
    bind.execute(_DROP_TABLE)


def downgrade():
    # No-op: the former targets are not kept; the removed links are logged
    pass
