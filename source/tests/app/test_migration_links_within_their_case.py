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
and 6694ae40d64e (bind mocked)."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from sqlalchemy.sql.elements import TextClause

import app.alembic.links_within_their_case as shared
from app.alembic.links_within_their_case import links_bring_within_their_case
from app.alembic.links_within_their_case import links_statements


_LINKS = links_statements(
    '0123abcd4567', 'thing_link', 'thing_link_id',
    owner_id='owner_id', owner_table='owners',
    linked_id='thing_id', linked_table='things', same=('thing_type', 'thing_name'),
    name='Owner-thing', owner_kind='owner', linked_kind='thing', same_what='type and name'
)

_OF_THIS = "backup.revision = '0123abcd4567' AND backup.link_table = 'thing_link'"


def _sql(statement):
    return ' '.join(str(statement).split())


def _removed_link(copy_id, action='removed', link_id=7, target_id=None, owner_id=3, owner_case_id=1, linked_id=9,
                  linked_case_id=2):
    return SimpleNamespace(id=copy_id, action=action, link_id=link_id, target_id=target_id, owner_id=owner_id,
                           owner_case_id=owner_case_id, linked_id=linked_id, linked_case_id=linked_case_id)


class _Database:
    """A mocked bind recording the statements and answering the counts."""

    def __init__(self, copied=0, repointed=0, duplicates=0, removed=0, removed_links=()):
        self._answers = SimpleNamespace(copied=copied, repointed=repointed, duplicates=duplicates, removed=removed,
                                        removed_links=list(removed_links))
        self.statements = []
        self.parameters = []
        self.bind = MagicMock()
        self.bind.execute.side_effect = self._execute

    def _execute(self, statement, parameters=None):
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
        elif sql.startswith('SELECT backup.id'):
            self.parameters.append(parameters)
            after = [link for link in answers.removed_links if link.id > parameters['after']]
            result.all.return_value = after[:shared._PAGE_SIZE]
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

    def test_should_list_the_removed_links_with_the_case_of_their_owner_and_linked_row_a_page_at_a_time(self):
        self.assertEqual(
            'SELECT backup.id, backup.action, backup.link_id, backup.target_id, '
            "(backup.original ->> 'owner_id')::bigint AS owner_id, owner.case_id AS owner_case_id, "
            "(backup.original ->> 'thing_id')::bigint AS linked_id, linked.case_id AS linked_case_id "
            'FROM migration_link_backup AS backup '
            "LEFT JOIN owners AS owner ON owner.owner_id = (backup.original ->> 'owner_id')::bigint "
            "LEFT JOIN things AS linked ON linked.thing_id = (backup.original ->> 'thing_id')::bigint "
            f"WHERE {_OF_THIS} AND backup.action <> 'repointed' AND backup.id > :after "
            'ORDER BY backup.id LIMIT 1000', _sql(_LINKS.removed_links))

    def test_should_need_no_transaction(self):
        # Upgrading from IRIS 2.4 runs the migrations outside any transaction
        # (11aa5b725b8e and 3715d4fac4de COMMIT midway): a temporary table ON
        # COMMIT DROP was gone by the next statement
        statements = [value for value in vars(_LINKS).values() if isinstance(value, TextClause)]
        statements += [shared._CREATE_BACKUP, shared._ANALYZE_BACKUP, shared._DROP_BACKUP]
        self.assertEqual(7, len(statements))
        for statement in statements:
            sql = _sql(statement).upper()
            for needs_a_transaction in ('TEMPORARY', 'ON COMMIT', 'SAVEPOINT'):
                self.assertNotIn(needs_a_transaction, sql)
            self.assertNotIn('stream_results', statement.get_execution_options())

    def test_should_copy_the_links_to_a_table_of_their_own(self):
        self.assertEqual(
            'CREATE TABLE IF NOT EXISTS migration_link_backup (id bigserial PRIMARY KEY, '
            'revision varchar(32) NOT NULL, link_table varchar(64) NOT NULL, link_id bigint NOT NULL, '
            'action varchar(16) NOT NULL, original jsonb NOT NULL, target_id bigint, '
            'created_at timestamp without time zone NOT NULL DEFAULT now(), UNIQUE (link_table, link_id))',
            _sql(shared._CREATE_BACKUP))

    def test_should_copy_the_links_then_repoint_remove_and_log_them_then_drop_the_copies(self):
        database, _ = self._upgrade(copied=3, repointed=1, removed=2)
        self.assertEqual(['CREATE TABLE IF', 'INSERT INTO migration_link_backup', 'ANALYZE migration_link_backup',
                          'WITH repointed AS', 'WITH removed AS', 'SELECT backup.id, backup.action,',
                          'DROP TABLE migration_link_backup'], database.kinds())

    def test_should_repoint_remove_and_log_the_links_an_earlier_run_copied(self):
        database, messages = self._upgrade(copied=0, repointed=1, duplicates=1, removed_links=[
            _removed_link(1, action='duplicate', target_id=4)])
        self.assertEqual(['CREATE TABLE IF', 'INSERT INTO migration_link_backup', 'WITH repointed AS',
                          'WITH removed AS', 'SELECT backup.id, backup.action,', 'DROP TABLE migration_link_backup'],
                         database.kinds())
        self.assertEqual(2, len(messages))

    def test_should_log_each_link_removed_then_sum_up(self):
        _, messages = self._upgrade(copied=4, repointed=1, duplicates=1, removed=2, removed_links=[
            _removed_link(2, action='duplicate', link_id=5, target_id=4, owner_id=3, owner_case_id=1, linked_id=6,
                          linked_case_id=2),
            _removed_link(3, link_id=7, owner_id=3, owner_case_id=1, linked_id=8, linked_case_id=2),
            _removed_link(4, link_id=9, owner_id=10, owner_case_id=2, linked_id=11, linked_case_id=None),
        ])
        self.assertEqual([
            'Owner-thing link 5 across cases removed: owner 3 of case 1, thing 6 of case 2; '
            'the owner is linked to thing 4 of its case already',
            'Owner-thing link 7 across cases removed: owner 3 of case 1, thing 8 of case 2; '
            'the owner\'s case has no thing of that type and name',
            'Owner-thing link 9 across cases removed: owner 10 of case 2, thing 11 of no case; '
            'the owner\'s case has no thing of that type and name',
            'Owner-thing links across cases: 1 re-pointed to the thing of the owner\'s case with the same type and '
            'name, 1 removed as duplicates, 2 removed',
        ], messages)

    def test_should_log_the_removed_links_a_page_at_a_time(self):
        with patch.object(shared, '_PAGE_SIZE', 2):
            database, messages = self._upgrade(removed=5, removed_links=[
                _removed_link(copy_id, link_id=copy_id) for copy_id in (3, 5, 6, 8, 9)])
        self.assertEqual([{'after': 0}, {'after': 5}, {'after': 8}], database.parameters)
        self.assertEqual(6, len(messages))

    def test_should_drop_the_copies_when_every_link_is_within_its_case(self):
        database, messages = self._upgrade()
        self.assertEqual('DROP TABLE migration_link_backup', database.statements[-1])
        self.assertEqual([], messages)
