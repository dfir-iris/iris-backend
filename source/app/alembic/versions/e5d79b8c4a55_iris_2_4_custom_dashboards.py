#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""The custom dashboards revision of IRIS 2.4.25 to 2.4.29, kept so their
databases can be upgraded.

IRIS 2.4.25 added this revision after d5a720d1b99b, and the database of every
instance from 2.4.25 on is stamped with it. Without it in the chain, alembic
cannot locate the revision the database is at: post_init fails, IRIS does not
start, and the app container restarts in a loop.

It does nothing here: c7f1e2a4d810 creates the custom dashboard tables in
their v3 shape, or reconciles those 2.4.25 created, and 94d58a0f89cb moves
the permission bits 2.4.25 added to where v3 has them.

Revision ID: e5d79b8c4a55
Revises: d5a720d1b99b
Create Date: 2025-11-10 10:00:00.000000
"""


revision = 'e5d79b8c4a55'
down_revision = 'd5a720d1b99b'
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
