#  IRIS Source Code
#  Copyright (C) 2026 - DFIR-IRIS
#  contact@dfir-iris.org
#
#  This program is free software; you can redistribute it and/or
#  modify it under the terms of the GNU Lesser General Public
#  License as published by the Free Software Foundation; either
#  version 3 of the License, or (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
#  Lesser General Public License for more details.
#
#  You should have received a copy of the GNU Lesser General Public License
#  along with this program; if not, write to the Free Software Foundation,
#  Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""Bringing links back within their case without losing any, for the
migrations 70c2c637f940 (IOC-asset links) and 6694ae40d64e (event links).

A link goes from an owner (an asset, an event) to a linked row (an IOC,
an asset). When the linked row is of another case than the owner's, or
of none, the link is re-pointed to the row of the owner's case that is
the same (the lowest id if several). When the owner is already linked to
that row, or an earlier link of the owner is re-pointed to it, the link
is a duplicate and is removed. When the owner's case has no such row,
the link is removed.

Each link re-pointed or removed is first copied, as it was, to
`migration_link_backup`, with what is done to it. The downgrade puts
the links back from there, then drops their copies; the table is
dropped once empty, so an install with nothing to bring back never
keeps it.

Upgrading from IRIS 2.4, the migrations run outside any transaction
(11aa5b725b8e and 3715d4fac4de COMMIT midway, so each statement after
commits on its own). Hence no temporary table, savepoint or server-side
cursor, and an upgrade stopped midway can run again: a link already
copied is not copied again, and a link is only re-pointed or removed
while it still points where it did when copied.
"""
import logging
from types import SimpleNamespace

from sqlalchemy import text

from app.alembic.alembic_utils import _has_table


BACKUP_TABLE = 'migration_link_backup'

_log = logging.getLogger('alembic.runtime.migration')

# `original`: the link as it was (`to_jsonb`); `target_id`: the row it is
# re-pointed to
_CREATE_BACKUP = text(
    f'CREATE TABLE IF NOT EXISTS {BACKUP_TABLE} ('
    'id bigserial PRIMARY KEY, '
    'revision varchar(32) NOT NULL, '
    'link_table varchar(64) NOT NULL, '
    'link_id bigint NOT NULL, '
    'action varchar(16) NOT NULL, '
    'original jsonb NOT NULL, '
    'target_id bigint, '
    'created_at timestamp without time zone NOT NULL DEFAULT now(), '
    'UNIQUE (link_table, link_id)'
    ')'
)

_ANALYZE_BACKUP = text(f'ANALYZE {BACKUP_TABLE}')

_BACKUP_IS_EMPTY = text(f'SELECT NOT EXISTS (SELECT 1 FROM {BACKUP_TABLE})')

_DROP_BACKUP = text(f'DROP TABLE {BACKUP_TABLE}')


def links_statements(revision, table, link_id, owner_id, owner_table, linked_id, linked_table, same,
                     references, name, owner_kind, linked_kind, same_what):
    """The statements bringing the links of `table` (key `link_id`, from
    `owner_table` by `owner_id` to `linked_table` by `linked_id`) within
    their owner's case; two rows of `linked_table` are the same when
    their `same` columns are. `references`: each column of the link
    referencing a table, by the table's column of the same name, to
    check before putting a removed link back. `name`, `owner_kind`,
    `linked_kind` and `same_what` word the logs.

    Set-based, so the time and memory stay flat with the number of links."""
    of_this = f"backup.revision = '{revision}' AND backup.link_table = '{table}'"
    original_linked = f"(backup.original ->> '{linked_id}')::bigint"
    same_as_linked = ' '.join(f'AND own.{column} IS NOT DISTINCT FROM linked.{column}' for column in same)
    referenced = ' '.join(
        f"AND ((backup.original ->> '{column}') IS NULL OR EXISTS (SELECT 1 FROM {referenced_table} AS referenced "
        f"WHERE referenced.{column} = (backup.original ->> '{column}')::bigint))"
        for column, referenced_table in references
    )
    return SimpleNamespace(
        revision=revision,
        table=table,
        name=name,
        owner_kind=owner_kind,
        linked_kind=linked_kind,
        same_what=same_what,
        # Copies each link leaving its owner's case, with the row of the
        # owner's case that is the same (`target_id`, NULL without one) and
        # what to do with it (`action`): `removed` when the case has none;
        # `duplicate` when the owner is already linked to it, or an earlier
        # link of the owner is re-pointed to it; else `repointed`
        back_up=text(
            f'INSERT INTO {BACKUP_TABLE} (revision, link_table, link_id, action, original, target_id) '
            f"SELECT '{revision}', '{table}', link.{link_id}, CASE "
            "WHEN across.own_id IS NULL THEN 'removed' "
            'WHEN across.own_linked OR row_number() OVER ('
            'PARTITION BY across.owner_id, across.own_id ORDER BY across.link_id) > 1 '
            "THEN 'duplicate' "
            "ELSE 'repointed' END, "
            'to_jsonb(link), across.own_id '
            'FROM ('
            f'SELECT link.{link_id} AS link_id, link.{owner_id} AS owner_id, '
            f'min(own.{linked_id}) AS own_id, '
            f'bool_or(own_link.{link_id} IS NOT NULL) AS own_linked '
            f'FROM {table} AS link '
            f'JOIN {owner_table} AS owner ON owner.{owner_id} = link.{owner_id} '
            f'JOIN {linked_table} AS linked ON linked.{linked_id} = link.{linked_id} '
            f'LEFT JOIN {linked_table} AS own ON own.case_id = owner.case_id {same_as_linked} '
            f'LEFT JOIN {table} AS own_link ON own_link.{owner_id} = link.{owner_id} '
            f'AND own_link.{linked_id} = own.{linked_id} '
            'WHERE owner.case_id IS NOT NULL '
            'AND linked.case_id IS DISTINCT FROM owner.case_id '
            f'GROUP BY link.{link_id}, link.{owner_id}'
            ') AS across '
            f'JOIN {table} AS link ON link.{link_id} = across.link_id '
            'ON CONFLICT (link_table, link_id) DO NOTHING'
        ),
        repoint=text(
            'WITH repointed AS ('
            f'UPDATE {table} AS link SET {linked_id} = backup.target_id '
            f'FROM {BACKUP_TABLE} AS backup '
            f"WHERE {of_this} AND backup.action = 'repointed' "
            f'AND link.{link_id} = backup.link_id AND link.{linked_id} = {original_linked} '
            f'RETURNING link.{link_id}'
            ') '
            'SELECT count(*) FROM repointed'
        ),
        remove=text(
            'WITH removed AS ('
            f'DELETE FROM {table} AS link '
            f'USING {BACKUP_TABLE} AS backup '
            f"WHERE {of_this} AND backup.action <> 'repointed' "
            f'AND link.{link_id} = backup.link_id AND link.{linked_id} = {original_linked} '
            'RETURNING backup.action'
            ') '
            "SELECT count(*) FILTER (WHERE action = 'duplicate') AS duplicates, "
            "count(*) FILTER (WHERE action = 'removed') AS removed "
            'FROM removed'
        ),
        # Only the links still pointing where they were re-pointed to, back
        # to a row that still exists
        restore_repointed=text(
            'WITH restored AS ('
            f'UPDATE {table} AS link SET {linked_id} = {original_linked} '
            f'FROM {BACKUP_TABLE} AS backup '
            f"WHERE {of_this} AND backup.action = 'repointed' "
            f'AND link.{link_id} = backup.link_id AND link.{linked_id} = backup.target_id '
            f'AND EXISTS (SELECT 1 FROM {linked_table} AS linked WHERE linked.{linked_id} = {original_linked}) '
            f'RETURNING link.{link_id}'
            ') '
            'SELECT count(*) FROM restored'
        ),
        # Only the links whose rows all still exist
        restore_removed=text(
            'WITH restored AS ('
            f'INSERT INTO {table} '
            'SELECT restored.* '
            f'FROM {BACKUP_TABLE} AS backup '
            f'CROSS JOIN LATERAL jsonb_populate_record(NULL::{table}, backup.original) AS restored '
            f"WHERE {of_this} AND backup.action <> 'repointed' "
            f'AND NOT EXISTS (SELECT 1 FROM {table} AS link WHERE link.{link_id} = backup.link_id) '
            f'{referenced} '
            'ON CONFLICT DO NOTHING '
            f'RETURNING {link_id}'
            ') '
            'SELECT count(*) FROM restored'
        ),
        forget_restored=text(
            f'DELETE FROM {BACKUP_TABLE} AS backup '
            f'WHERE {of_this} '
            f'AND EXISTS (SELECT 1 FROM {table} AS link '
            f'WHERE link.{link_id} = backup.link_id AND link.{linked_id} = {original_linked})'
        ),
        count_kept=text(f'SELECT count(*) FROM {BACKUP_TABLE} AS backup WHERE {of_this}'),
    )


def _drop_backup_when_empty(bind):
    if bind.execute(_BACKUP_IS_EMPTY).scalar_one():
        bind.execute(_DROP_BACKUP)


def links_bring_within_their_case(bind, all_links):
    """Upgrade: brings the links of each of `all_links` (from
    `links_statements`) within their owner's case."""
    bind.execute(_CREATE_BACKUP)
    for links in all_links:
        # Re-pointed and removed even when nothing new is copied: an earlier
        # run may have stopped after copying them
        if bind.execute(links.back_up).rowcount:
            bind.execute(_ANALYZE_BACKUP)
        repointed = bind.execute(links.repoint).scalar_one()
        removed = bind.execute(links.remove).one()
        if repointed or removed.duplicates or removed.removed:
            _log.warning(
                f'{links.name} links across cases: {repointed} re-pointed to the {links.linked_kind} of the '
                f'{links.owner_kind}\'s case with the same {links.same_what}, {removed.duplicates} removed as '
                f'duplicates, {removed.removed} removed; each kept as it was in {BACKUP_TABLE} '
                f'(link_table \'{links.table}\', revision {links.revision}), which the downgrade restores it from'
            )
    _drop_backup_when_empty(bind)


def links_restore(bind, all_links):
    """Downgrade: puts back the links of each of `all_links` that
    `links_bring_within_their_case` re-pointed or removed, unless changed
    since or what they link no longer exists; those stay in the backup."""
    if not _has_table(BACKUP_TABLE):
        return

    for links in all_links:
        restored = bind.execute(links.restore_repointed).scalar_one()
        restored += bind.execute(links.restore_removed).scalar_one()
        bind.execute(links.forget_restored)
        kept = bind.execute(links.count_kept).scalar_one()
        if restored or kept:
            _log.warning(
                f'{links.name} links across cases: {restored} restored from {BACKUP_TABLE}; {kept} could not be, '
                f'changed since or linking a row that no longer exists, and stay there'
            )
    _drop_backup_when_empty(bind)
