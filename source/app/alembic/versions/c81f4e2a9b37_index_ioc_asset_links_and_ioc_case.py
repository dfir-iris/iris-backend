#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Index the IOC-asset links and the case of the IOCs.

`ioc_asset_link` had only its primary key and `ioc` no index on its
case: the links of an asset (read with it, replaced on each update, the
links of the event's assets checked when an event syncs them), the
links of an IOC (removed with it) and the IOCs of a case (its lists,
the checks of the ids an asset or event links to, the IOCs an alert
merged into the case already has) were read by scanning the whole
table, every case's rows.

- `ix_ioc_asset_link_asset_id`, `ix_ioc_asset_link_ioc_id`
- `ix_ioc_case_id`

The names `index=True` gives the columns: `db.create_all()` creates
them on a fresh install, before the migrations, so each is only made
when missing.

Revision ID: c81f4e2a9b37
Revises: 70c2c637f940
Create Date: 2026-12-18
"""
from alembic import op

from app.alembic.alembic_utils import _has_table
from app.alembic.alembic_utils import index_exists


revision = 'c81f4e2a9b37'
down_revision = '70c2c637f940'
branch_labels = None
depends_on = None

_INDEXES = (
    ('ioc_asset_link', 'ix_ioc_asset_link_asset_id', 'asset_id'),
    ('ioc_asset_link', 'ix_ioc_asset_link_ioc_id', 'ioc_id'),
    ('ioc', 'ix_ioc_case_id', 'case_id'),
)


def upgrade():
    for table, name, column in _INDEXES:
        if _has_table(table) and not index_exists(table, name):
            op.create_index(name, table, [column])


def downgrade():
    for table, name, _ in _INDEXES:
        if index_exists(table, name):
            op.drop_index(name, table_name=table)
