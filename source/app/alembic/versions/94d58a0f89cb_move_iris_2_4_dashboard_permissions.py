#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Move the dashboard permissions of IRIS 2.4.25 to the bits v3 has them at.

IRIS 2.4.25 added four permissions on `Group.group_permissions`:
statistics_read (0x1000), custom_dashboards_read (0x2000),
custom_dashboards_write (0x4000) and custom_dashboards_share (0x8000). v3
has no statistics_read, and lays the dashboard ones out one bit lower, with
war_rooms_read at 0x8000. Left as they were, a group allowed to read the
statistics and the dashboards could now edit the dashboards, and one allowed
to share them could no longer read them but could read the war rooms.

Each group is given what it had: statistics_read and custom_dashboards_read
become custom_dashboards_read (the statistics are the built-in Statistics
dashboard c7f1e2a4d810 seeds), write and share stay write and share.

Only on a database IRIS 2.4.25 or later wrote, which at this point is the one
whose custom_dashboard table has no is_system column: db.create_all() creates
the table with it on every other one, and c7f1e2a4d810 adds it later. Older
databases cannot have these bits set, but a fresh install can: fcc375ed37d1
seeds the Administrators group with the full v3 mask, where 0x8000 is
war_rooms_read.

Not idempotent, hence the gate: run twice, a share bit would become a
write bit. Once c7f1e2a4d810 adds is_system the gate is closed.

Revision ID: 94d58a0f89cb
Revises: e5d79b8c4a55
Create Date: 2026-12-21
"""
from alembic import op
from sqlalchemy import text

from app.alembic.alembic_utils import _has_table
from app.alembic.alembic_utils import _table_has_column


revision = '94d58a0f89cb'
down_revision = 'e5d79b8c4a55'
branch_labels = None
depends_on = None

# Literal values, not `Permissions.*`: a migration must keep meaning what it
# meant when written, whatever the enum later becomes.
_PERM_2_4_STATISTICS_READ = 0x1000
_PERM_2_4_CUSTOM_DASHBOARDS_READ = 0x2000
_PERM_2_4_CUSTOM_DASHBOARDS_WRITE = 0x4000
_PERM_2_4_CUSTOM_DASHBOARDS_SHARE = 0x8000
_PERMS_2_4 = (_PERM_2_4_STATISTICS_READ | _PERM_2_4_CUSTOM_DASHBOARDS_READ
              | _PERM_2_4_CUSTOM_DASHBOARDS_WRITE | _PERM_2_4_CUSTOM_DASHBOARDS_SHARE)

_PERM_CUSTOM_DASHBOARDS_READ = 0x1000
_PERM_CUSTOM_DASHBOARDS_WRITE = 0x2000
_PERM_CUSTOM_DASHBOARDS_SHARE = 0x4000
_PERM_WAR_ROOMS_READ = 0x8000
_PERMS_V3 = (_PERM_CUSTOM_DASHBOARDS_READ | _PERM_CUSTOM_DASHBOARDS_WRITE
             | _PERM_CUSTOM_DASHBOARDS_SHARE | _PERM_WAR_ROOMS_READ)


def _written_by_iris_2_4_25_or_later():
    return _has_table('custom_dashboard') and not _table_has_column('custom_dashboard', 'is_system')


def upgrade():
    if not _has_table('groups') or not _written_by_iris_2_4_25_or_later():
        return

    op.execute(text(_remap_statement({
        _PERM_2_4_STATISTICS_READ | _PERM_2_4_CUSTOM_DASHBOARDS_READ: _PERM_CUSTOM_DASHBOARDS_READ,
        _PERM_2_4_CUSTOM_DASHBOARDS_WRITE: _PERM_CUSTOM_DASHBOARDS_WRITE,
        _PERM_2_4_CUSTOM_DASHBOARDS_SHARE: _PERM_CUSTOM_DASHBOARDS_SHARE,
    }, cleared=_PERMS_2_4)))


def downgrade():
    # Back to the 2.4.25 layout, which is what the bits mean below this
    # revision whichever IRIS wrote the database (c7f1e2a4d810 has dropped
    # the table the upgrade looks at by then): reading the dashboards gives
    # back reading the statistics too, and war_rooms_read, which 2.4 has no
    # bit for, is dropped.
    if not _has_table('groups'):
        return

    op.execute(text(_remap_statement({
        _PERM_CUSTOM_DASHBOARDS_READ: _PERM_2_4_STATISTICS_READ | _PERM_2_4_CUSTOM_DASHBOARDS_READ,
        _PERM_CUSTOM_DASHBOARDS_WRITE: _PERM_2_4_CUSTOM_DASHBOARDS_WRITE,
        _PERM_CUSTOM_DASHBOARDS_SHARE: _PERM_2_4_CUSTOM_DASHBOARDS_SHARE,
    }, cleared=_PERMS_V3)))


def _remap_statement(moves, cleared):
    """Clear `cleared` from every group holding one of its bits, and set the
    bits each key of `moves` maps to on the groups holding any bit of the
    key. One statement, so every CASE reads the mask as it was before."""
    sets = ''.join(
        f' | (CASE WHEN group_permissions & {source} != 0 THEN {target} ELSE 0 END)'
        for source, target in moves.items()
    )
    return (f'UPDATE groups SET group_permissions = (group_permissions & ~{cleared}){sets}'
            f' WHERE group_permissions & {cleared} != 0')
