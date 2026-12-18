#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Remove the links between an asset and an IOC of another case.

Until the links were checked, a user with write access to a case could
link one of its assets to any IOC by id (an asset's `ioc_links`, an
event's `event_sync_iocs_assets`), then read that IOC back through the
asset: its value in the case report, the legacy asset view and modal.
An asset and its IOCs are in the same case everywhere else in IRIS, so a
link across cases is never legitimate and every one is deleted. Each is
logged first (the link, the asset and its case, the IOC and its case) so
an install can tell whether the flaw was used.

Links to an IOC or an asset without a case are left alone: no read
shows them, and they are not a disclosure between cases.

Idempotent: a second run finds nothing to delete.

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


def upgrade():
    if not _has_table('ioc_asset_link'):
        return

    bind = op.get_bind()
    links = bind.execute(text(
        'SELECT link.ioc_asset_link_id, link.asset_id, asset.case_id AS asset_case_id, '
        'link.ioc_id, ioc.case_id AS ioc_case_id '
        'FROM ioc_asset_link AS link '
        'JOIN case_assets AS asset ON asset.asset_id = link.asset_id '
        'JOIN ioc ON ioc.ioc_id = link.ioc_id '
        'WHERE asset.case_id <> ioc.case_id '
        'ORDER BY link.ioc_asset_link_id'
    )).fetchall()

    if not links:
        return

    for link in links:
        _log.warning(
            f'Removing IOC-asset link {link.ioc_asset_link_id} across cases: '
            f'asset {link.asset_id} of case {link.asset_case_id}, '
            f'IOC {link.ioc_id} of case {link.ioc_case_id}'
        )

    bind.execute(text(
        'DELETE FROM ioc_asset_link AS link '
        'USING case_assets AS asset, ioc '
        'WHERE asset.asset_id = link.asset_id '
        'AND ioc.ioc_id = link.ioc_id '
        'AND asset.case_id <> ioc.case_id'
    ))
    _log.warning(f'Removed {len(links)} IOC-asset link(s) across cases')


def downgrade():
    # No-op: the links removed were never legitimate, and are logged
    pass
