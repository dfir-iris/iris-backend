#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Bring the links between an event and its assets and IOCs back within
the event's case.

An event links to the assets and IOCs of its case, and saving one is now
refused when a link leaves it. `case_events_assets` and `case_events_ioc`
can still hold links from an event to an asset or IOC of another case:
merging an alert already escalated moved its IOCs and assets to the new
case, leaving the first case's events linked to them. Those events
showed the other case's asset or IOC in their timeline, and could no
longer be saved (each save sends the links back).

As migration 70c2c637f940 does for the IOC-asset links, each link from
an event to an asset (IOC) of another case, or of no case, is re-pointed
to the asset (IOC) of the event's case with the same type and name
(value), the lowest id if several; the link keeps its role. When the
event is already linked to that one, the link is a duplicate and is
removed. When the case has none, the link is removed.

No link is lost: each one re-pointed or removed is kept as it was in
`migration_link_backup` (see app.alembic.links_within_their_case), and
the downgrade puts it back.

Idempotent: once run, no link of an event leaves its case.

Revision ID: 6694ae40d64e
Revises: c81f4e2a9b37
Create Date: 2026-12-18
"""
from alembic import op

from app.alembic.alembic_utils import _has_table
from app.alembic.links_within_their_case import links_bring_within_their_case
from app.alembic.links_within_their_case import links_restore
from app.alembic.links_within_their_case import links_statements


revision = '6694ae40d64e'
down_revision = 'c81f4e2a9b37'
branch_labels = None
depends_on = None

_EVENT_ASSETS = links_statements(
    revision, 'case_events_assets', 'id',
    owner_id='event_id', owner_table='cases_events',
    linked_id='asset_id', linked_table='case_assets', same=('asset_type_id', 'asset_name'),
    references=(('event_id', 'cases_events'), ('asset_id', 'case_assets'), ('case_id', 'cases')),
    name='Event-asset', owner_kind='event', linked_kind='asset', same_what='type and name'
)
_EVENT_IOCS = links_statements(
    revision, 'case_events_ioc', 'id',
    owner_id='event_id', owner_table='cases_events',
    linked_id='ioc_id', linked_table='ioc', same=('ioc_type_id', 'ioc_value'),
    references=(('event_id', 'cases_events'), ('ioc_id', 'ioc'), ('case_id', 'cases')),
    name='Event-IOC', owner_kind='event', linked_kind='IOC', same_what='type and value'
)


def _present(all_links):
    if not _has_table('cases_events'):
        return []
    return [links for links in all_links if _has_table(links.table)]


def upgrade():
    present = _present((_EVENT_ASSETS, _EVENT_IOCS))
    if present:
        links_bring_within_their_case(op.get_bind(), present)


def downgrade():
    present = _present((_EVENT_ASSETS, _EVENT_IOCS))
    if present:
        links_restore(op.get_bind(), present)
