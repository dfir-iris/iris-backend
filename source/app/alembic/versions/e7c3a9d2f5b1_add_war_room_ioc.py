#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org

"""IOCs held by a war room without any case.

- `war_room_ioc`: an indicator of the war-room scope that lives in the
  room only, until it is pushed to attached cases. One row per room and
  indicator: unique on the md5 of the trimmed, lower-cased value (a
  value can be longer than a btree entry allows). The IOC type is
  RESTRICT, like on `ioc`; the TLP and the authors are SET NULL.

Idempotent via `_has_table`: `db.create_all()` runs before the
migrations on a fresh install and already creates the table.

Revision ID: e7c3a9d2f5b1
Revises: d5f2b8c4a9e1
Create Date: 2026-12-09
"""
import sqlalchemy as sa
from alembic import op

from app.alembic.alembic_utils import _has_table


revision = 'e7c3a9d2f5b1'
down_revision = 'd5f2b8c4a9e1'
branch_labels = None
depends_on = None

_TABLE = 'war_room_ioc'


def upgrade():
    if _has_table(_TABLE):
        return
    op.create_table(
        _TABLE,
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('war_room_id', sa.BigInteger(),
                  sa.ForeignKey('war_room.war_room_id', ondelete='CASCADE'), nullable=False),
        sa.Column('ioc_value', sa.Text(), nullable=False),
        sa.Column('ioc_type_id', sa.Integer(),
                  sa.ForeignKey('ioc_type.type_id', ondelete='RESTRICT'), nullable=False),
        sa.Column('ioc_tlp_id', sa.Integer(),
                  sa.ForeignKey('tlp.tlp_id', ondelete='SET NULL'), nullable=True),
        sa.Column('ioc_description', sa.Text(), nullable=True),
        sa.Column('ioc_tags', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.text('now()')),
        sa.Column('created_by_id', sa.BigInteger(),
                  sa.ForeignKey('user.id', ondelete='SET NULL'), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=False, server_default=sa.text('now()')),
        sa.Column('updated_by_id', sa.BigInteger(),
                  sa.ForeignKey('user.id', ondelete='SET NULL'), nullable=True),
    )
    op.create_index('ix_war_room_ioc_war_room_id', _TABLE, ['war_room_id'])
    op.create_index('uq_war_room_ioc_value', _TABLE,
                    ['war_room_id', sa.text('md5(lower(btrim(ioc_value)))')], unique=True)


def downgrade():
    if _has_table(_TABLE):
        op.drop_table(_TABLE)
