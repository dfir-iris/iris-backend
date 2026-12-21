#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""Grant the custom dashboards, war rooms, alert clusters, cluster rules and
investigation flows permissions to the groups that already administer the
server.

The permissions are bits on `Group.group_permissions`. A fresh install needs
nothing from this: `ac_get_mask_full_permissions()` walks the `Permissions`
enum, so the Administrators group is created with them. But `post_init` only
seeds a group's mask on the boot that creates it, and the migrations that
added these features (c7f1e2a4d810, d4f0a23c8e51, a1c9f7b2e3d4) granted
nothing. On an instance upgraded from IRIS 2.4 the administrators were
refused the alert clusters, the cluster rules, the investigation flows and
the custom dashboards until they ticked the permissions in their own group.
Same gap, and same fix, as the
`asset_manager_*` bits in c7f3a91d0e42 and `case_access_manage` in
e5a2c8f17b93.

Scoped to holders of `server_administrator`, who can already give their own
group any permission: this hands nobody a right they could not take. Every
other group, Analysts included, is left alone — granting the new features is
an administrator's decision.

Idempotent: OR-ing a bit in twice is a no-op.

Revision ID: 01e702e6c795
Revises: 6694ae40d64e
Create Date: 2026-12-21
"""
from alembic import op
from sqlalchemy import text

from app.alembic.alembic_utils import _has_table


revision = '01e702e6c795'
down_revision = '6694ae40d64e'
branch_labels = None
depends_on = None

# Literal values, not `Permissions.*`: a migration must keep meaning what it
# meant when written, whatever the enum later becomes.
_PERM_SERVER_ADMINISTRATOR = 0x2
_PERM_CUSTOM_DASHBOARDS_READ = 0x1000
_PERM_CUSTOM_DASHBOARDS_WRITE = 0x2000
_PERM_CUSTOM_DASHBOARDS_SHARE = 0x4000
_PERM_WAR_ROOMS_READ = 0x8000
_PERM_WAR_ROOMS_WRITE = 0x10000
_PERM_WAR_ROOMS_CREATE = 0x20000
_PERM_ALERT_CLUSTERS_READ = 0x40000
_PERM_ALERT_CLUSTERS_WRITE = 0x80000
_PERM_ALERT_CLUSTERS_DELETE = 0x100000
_PERM_CLUSTER_RULES_READ = 0x200000
_PERM_CLUSTER_RULES_WRITE = 0x400000
_PERM_INVESTIGATION_FLOWS_READ = 0x800000
_PERM_INVESTIGATION_FLOWS_WRITE = 0x1000000
_PERMS = (_PERM_CUSTOM_DASHBOARDS_READ | _PERM_CUSTOM_DASHBOARDS_WRITE | _PERM_CUSTOM_DASHBOARDS_SHARE
          | _PERM_WAR_ROOMS_READ | _PERM_WAR_ROOMS_WRITE | _PERM_WAR_ROOMS_CREATE
          | _PERM_ALERT_CLUSTERS_READ | _PERM_ALERT_CLUSTERS_WRITE | _PERM_ALERT_CLUSTERS_DELETE
          | _PERM_CLUSTER_RULES_READ | _PERM_CLUSTER_RULES_WRITE
          | _PERM_INVESTIGATION_FLOWS_READ | _PERM_INVESTIGATION_FLOWS_WRITE)


def upgrade():
    if not _has_table('groups'):
        return

    op.execute(text(f"""
        UPDATE groups
        SET group_permissions = group_permissions | {_PERMS}
        WHERE group_permissions & {_PERM_SERVER_ADMINISTRATOR} != 0
    """))


def downgrade():
    # Nothing to undo: the permissions still exist below this revision, and
    # a bit granted here cannot be told from one an administrator ticked.
    pass
