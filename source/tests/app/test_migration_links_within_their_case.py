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

"""app.alembic.links_within_their_case, shared by migrations 70c2c637f940
and 6694ae40d64e (bind / schema probe mocked)."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from sqlalchemy.sql.elements import TextClause

import app.alembic.links_within_their_case as shared
from app.alembic.links_within_their_case import links_bring_within_their_case
from app.alembic.links_within_their_case import links_restore
from app.alembic.links_within_their_case import links_statements


_LINKS = links_statements(
    '0123abcd4567', 'thing_link', 'thing_link_id',
    owner_id='owner_id', owner_table='owners',
    linked_id='thing_id', linked_table='things', same=('thing_type', 'thing_name'),
    references=(('owner_id', 'owners'), ('thing_id', 'things')),
    name='Owner-thing', owner_kind='owner', linked_kind='thing', same_what='type and name'
)

_OF_THIS = "backup.revision = '0123abcd4567' AND backup.link_table = 'thing_link'"


def _sql(statement):
    return ' '.join(str(statement).split())


class _Database:
    """A mocked bind recording the statements and answering the counts."""

    def __init__(self, copied=0, repointed=0, duplicates=0, removed=0, restored_repointed=0, restored_removed=0,
                 kept=0, empty=True):
        self._answers = SimpleNamespace(copied=copied, repointed=repointed, duplicates=duplicates, removed=removed,
                                        restored_repointed=restored_repointed, restored_removed=restored_removed,
                                        kept=kept, empty=empty)
        self.statements = []
        self.bind = MagicMock()
        self.bind.execute.side_effect = self._execute

    def _execute(self, statement, *args):
        sql = _sql(statement)
        self.statements.append(sql)
        answers = self._answers
        result = MagicMock()
        if sql.startswith('INSERT INTO migration_link_backup'):
            result.rowcount = answers.copied
        elif sql.startswith('WITH repointed AS'):
            result.scalar_one.return_value = answers.repointed
        elif sql.startswith('WITH removed AS'):
            result.one.return_value = SimpleNamespace(duplicates=answers.duplicates, removed=answers.removed)
        elif sql.startswith('WITH restored AS (UPDATE'):
            result.scalar_one.return_value = answers.restored_repointed
        elif sql.startswith('WITH restored AS (INSERT'):
            result.scalar_one.return_value = answers.restored_removed
        elif sql.startswith('SELECT count(*) FROM migration_link_backup'):
            result.scalar_one.return_value = answers.kept
        elif sql.startswith('SELECT NOT EXISTS'):
            result.scalar_one.return_value = answers.empty
        return result

    def kinds(self):
        return [' '.join(statement.split(' ', 3)[:3]) for statement in self.statements]


class TestLinksWithinTheirCase(TestCase):

    def _upgrade(self, **answers):
        database = _Database(**answers)
        log = MagicMock()
        with patch.object(shared, '_log', log):
            links_bring_within_their_case(database.bind, [_LINKS])
        return database, [call.args[0] for call in log.warning.call_args_list]

    def _downgrade(self, has_backup=True, **answers):
        database = _Database(**answers)
        log = MagicMock()
        with patch.object(shared, '_has_table', return_value=has_backup) as has_table, \
                patch.object(shared, '_log', log):
            links_restore(database.bind, [_LINKS])
        has_table.assert_called_once_with('migration_link_backup')
        return database, [call.args[0] for call in log.warning.call_args_list]

    def test_should_copy_each_link_leaving_its_owner_case_as_it_was_before_changing_it(self):
        back_up = _sql(_LINKS.back_up)
        self.assertTrue(back_up.startswith(
            'INSERT INTO migration_link_backup (revision, link_table, link_id, action, original, target_id) '
            "SELECT '0123abcd4567', 'thing_link', link.thing_link_id, CASE "), back_up)
        self.assertIn('to_jsonb(link), across.own_id FROM (', back_up)
        self.assertIn('FROM thing_link AS link JOIN owners AS owner ON owner.owner_id = link.owner_id '
                      'JOIN things AS linked ON linked.thing_id = link.thing_id ', back_up)
        self.assertIn('WHERE owner.case_id IS NOT NULL AND linked.case_id IS DISTINCT FROM owner.case_id', back_up)

    def test_should_look_for_the_lowest_row_of_the_owner_case_that_is_the_same(self):
        back_up = _sql(_LINKS.back_up)
        self.assertIn('LEFT JOIN things AS own ON own.case_id = owner.case_id '
                      'AND own.thing_type IS NOT DISTINCT FROM linked.thing_type '
                      'AND own.thing_name IS NOT DISTINCT FROM linked.thing_name', back_up)
        self.assertIn('min(own.thing_id) AS own_id', back_up)

    def test_should_keep_one_link_per_owner_and_row_of_its_case(self):
        self.assertIn("CASE WHEN across.own_id IS NULL THEN 'removed' "
                      'WHEN across.own_linked OR row_number() OVER ('
                      'PARTITION BY across.owner_id, across.own_id ORDER BY across.link_id) > 1 '
                      "THEN 'duplicate' ELSE 'repointed' END", _sql(_LINKS.back_up))

    def test_should_not_copy_a_link_already_copied(self):
        self.assertTrue(_sql(_LINKS.back_up).endswith('ON CONFLICT (link_table, link_id) DO NOTHING'))

    def test_should_only_repoint_the_links_still_pointing_where_they_did_when_copied(self):
        self.assertEqual(
            'WITH repointed AS (UPDATE thing_link AS link SET thing_id = backup.target_id '
            f"FROM migration_link_backup AS backup WHERE {_OF_THIS} AND backup.action = 'repointed' "
            "AND link.thing_link_id = backup.link_id AND link.thing_id = (backup.original ->> 'thing_id')::bigint "
            'RETURNING link.thing_link_id) SELECT count(*) FROM repointed', _sql(_LINKS.repoint))

    def test_should_only_remove_the_links_still_pointing_where_they_did_when_copied(self):
        self.assertEqual(
            'WITH removed AS (DELETE FROM thing_link AS link USING migration_link_backup AS backup '
            f"WHERE {_OF_THIS} AND backup.action <> 'repointed' "
            "AND link.thing_link_id = backup.link_id AND link.thing_id = (backup.original ->> 'thing_id')::bigint "
            "RETURNING backup.action) SELECT count(*) FILTER (WHERE action = 'duplicate') AS duplicates, "
            "count(*) FILTER (WHERE action = 'removed') AS removed FROM removed", _sql(_LINKS.remove))

    def test_should_need_no_transaction(self):
        # Upgrading from IRIS 2.4 runs the migrations outside any transaction
        # (11aa5b725b8e and 3715d4fac4de COMMIT midway): a temporary table ON
        # COMMIT DROP was gone by the next statement
        statements = [value for value in vars(_LINKS).values() if isinstance(value, TextClause)]
        statements += [shared._CREATE_BACKUP, shared._ANALYZE_BACKUP, shared._BACKUP_IS_EMPTY, shared._DROP_BACKUP]
        self.assertEqual(11, len(statements))
        for statement in statements:
            sql = _sql(statement).upper()
            for needs_a_transaction in ('TEMPORARY', 'ON COMMIT', 'SAVEPOINT'):
                self.assertNotIn(needs_a_transaction, sql)
            self.assertNotIn('stream_results', statement.get_execution_options())
            self.assertEqual({}, dict(statement._bindparams), sql)

    def test_should_keep_the_copies_in_a_table_of_their_own(self):
        self.assertEqual(
            'CREATE TABLE IF NOT EXISTS migration_link_backup (id bigserial PRIMARY KEY, '
            'revision varchar(32) NOT NULL, link_table varchar(64) NOT NULL, link_id bigint NOT NULL, '
            'action varchar(16) NOT NULL, original jsonb NOT NULL, target_id bigint, '
            'created_at timestamp without time zone NOT NULL DEFAULT now(), UNIQUE (link_table, link_id))',
            _sql(shared._CREATE_BACKUP))

    def test_should_copy_the_links_then_repoint_then_remove_them(self):
        database, _ = self._upgrade(copied=3, repointed=1, removed=2, empty=False)
        self.assertEqual(['CREATE TABLE IF', 'INSERT INTO migration_link_backup', 'ANALYZE migration_link_backup',
                          'WITH repointed AS', 'WITH removed AS', 'SELECT NOT EXISTS'], database.kinds())

    def test_should_repoint_and_remove_the_links_an_earlier_run_copied(self):
        database, messages = self._upgrade(copied=0, repointed=1, duplicates=1, empty=False)
        self.assertEqual(['CREATE TABLE IF', 'INSERT INTO migration_link_backup', 'WITH repointed AS',
                          'WITH removed AS', 'SELECT NOT EXISTS'], database.kinds())
        self.assertEqual(1, len(messages))

    def test_should_sum_up_what_it_did_and_where_the_links_are_kept(self):
        _, messages = self._upgrade(copied=4, repointed=1, duplicates=1, removed=2, empty=False)
        self.assertEqual([
            'Owner-thing links across cases: 1 re-pointed to the thing of the owner\'s case with the same type and '
            'name, 1 removed as duplicates, 2 removed; each kept as it was in migration_link_backup '
            '(link_table \'thing_link\', revision 0123abcd4567), which the downgrade restores it from'
        ], messages)

    def test_should_drop_the_backup_when_every_link_is_within_its_case(self):
        database, messages = self._upgrade()
        self.assertEqual('DROP TABLE migration_link_backup', database.statements[-1])
        self.assertEqual([], messages)

    def test_should_keep_the_backup_of_another_migration(self):
        database, _ = self._upgrade(empty=False)
        self.assertNotIn('DROP TABLE migration_link_backup', database.statements)

    def test_should_restore_the_repointed_links_then_the_removed_ones_then_forget_them(self):
        database, _ = self._downgrade(restored_repointed=1, restored_removed=2)
        self.assertEqual(['WITH restored AS', 'WITH restored AS', 'DELETE FROM migration_link_backup',
                          'SELECT count(*) FROM', 'SELECT NOT EXISTS', 'DROP TABLE migration_link_backup'],
                         database.kinds())
        self.assertTrue(database.statements[0].startswith('WITH restored AS (UPDATE thing_link'))
        self.assertTrue(database.statements[1].startswith('WITH restored AS (INSERT INTO thing_link'))

    def test_should_only_restore_a_repointed_link_still_pointing_to_a_row_that_was_its_target(self):
        self.assertEqual(
            "WITH restored AS (UPDATE thing_link AS link SET thing_id = (backup.original ->> 'thing_id')::bigint "
            f"FROM migration_link_backup AS backup WHERE {_OF_THIS} AND backup.action = 'repointed' "
            'AND link.thing_link_id = backup.link_id AND link.thing_id = backup.target_id '
            'AND EXISTS (SELECT 1 FROM things AS linked '
            "WHERE linked.thing_id = (backup.original ->> 'thing_id')::bigint) "
            'RETURNING link.thing_link_id) SELECT count(*) FROM restored', _sql(_LINKS.restore_repointed))

    def test_should_put_back_a_removed_link_as_it_was_when_its_rows_still_exist(self):
        self.assertEqual(
            'WITH restored AS (INSERT INTO thing_link SELECT restored.* FROM migration_link_backup AS backup '
            'CROSS JOIN LATERAL jsonb_populate_record(NULL::thing_link, backup.original) AS restored '
            f"WHERE {_OF_THIS} AND backup.action <> 'repointed' "
            'AND NOT EXISTS (SELECT 1 FROM thing_link AS link WHERE link.thing_link_id = backup.link_id) '
            "AND ((backup.original ->> 'owner_id') IS NULL OR EXISTS (SELECT 1 FROM owners AS referenced "
            "WHERE referenced.owner_id = (backup.original ->> 'owner_id')::bigint)) "
            "AND ((backup.original ->> 'thing_id') IS NULL OR EXISTS (SELECT 1 FROM things AS referenced "
            "WHERE referenced.thing_id = (backup.original ->> 'thing_id')::bigint)) "
            'ON CONFLICT DO NOTHING RETURNING thing_link_id) SELECT count(*) FROM restored',
            _sql(_LINKS.restore_removed))

    def test_should_only_forget_the_links_restored(self):
        self.assertEqual(
            f'DELETE FROM migration_link_backup AS backup WHERE {_OF_THIS} '
            'AND EXISTS (SELECT 1 FROM thing_link AS link WHERE link.thing_link_id = backup.link_id '
            "AND link.thing_id = (backup.original ->> 'thing_id')::bigint)", _sql(_LINKS.forget_restored))

    def test_should_say_what_it_restored_and_what_it_could_not(self):
        _, messages = self._downgrade(restored_repointed=1, restored_removed=2, kept=1, empty=False)
        self.assertEqual([
            'Owner-thing links across cases: 3 restored from migration_link_backup; 1 could not be, changed since '
            'or linking a row that no longer exists, and stay there'
        ], messages)

    def test_should_keep_the_backup_of_the_links_it_could_not_restore(self):
        database, _ = self._downgrade(kept=1, empty=False)
        self.assertNotIn('DROP TABLE migration_link_backup', database.statements)

    def test_should_restore_nothing_without_the_backup(self):
        database, messages = self._downgrade(has_backup=False)
        self.assertEqual([], database.statements)
        self.assertEqual([], messages)
