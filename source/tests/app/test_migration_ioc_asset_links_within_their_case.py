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

"""Migration 70c2c637f940 (op / schema probes mocked)."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch


_PATH = (Path(__file__).resolve().parents[2] / 'app' / 'alembic' / 'versions'
         / '70c2c637f940_bring_ioc_asset_links_within_their_case.py')


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_70c2c637f940', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _removed(link_id, asset_id, asset_case_id, ioc_id, ioc_case_id):
    return SimpleNamespace(ioc_asset_link_id=link_id, asset_id=asset_id, asset_case_id=asset_case_id,
                           ioc_id=ioc_id, ioc_case_id=ioc_case_id)


class TestIocAssetLinksWithinTheirCaseMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()

    def _upgrade(self, repointed=0, duplicates=0, removed=(), has_table=True):
        statements = []

        def execute(statement, *args):
            sql = ' '.join(str(statement).split())
            statements.append(sql)
            result = MagicMock()
            if sql.startswith('SELECT count(*)'):
                result.one.return_value = SimpleNamespace(
                    total=repointed + duplicates + len(removed), repointed=repointed,
                    duplicates=duplicates, removed=len(removed))
            elif sql.startswith('SELECT ioc_asset_link_id'):
                result.__iter__.return_value = iter(removed)
            return result

        bind = MagicMock()
        bind.execute.side_effect = execute
        op = MagicMock()
        op.get_bind.return_value = bind
        log = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=has_table), \
                patch.object(self.migration, '_log', log):
            self.migration.upgrade()
        return statements, [call.args[0] for call in log.warning.call_args_list]

    @staticmethod
    def _starting_with(statements, start):
        return next(statement for statement in statements if statement.startswith(start))

    def test_should_classify_the_links_of_a_case_asset_to_an_ioc_of_another_case_or_of_none(self):
        statements, _ = self._upgrade(repointed=1)
        self.assertTrue(statements[0].startswith('CREATE TEMPORARY TABLE ioc_asset_link_across_cases '))
        self.assertIn('asset.case_id IS NOT NULL', statements[0])
        self.assertIn('ioc.case_id IS DISTINCT FROM asset.case_id', statements[0])

    def test_should_look_for_the_lowest_ioc_of_the_asset_case_with_the_same_type_and_value(self):
        statements, _ = self._upgrade(repointed=1)
        self.assertIn('LEFT JOIN ioc AS own ON own.case_id = asset.case_id '
                      'AND own.ioc_type_id IS NOT DISTINCT FROM ioc.ioc_type_id '
                      'AND own.ioc_value IS NOT DISTINCT FROM ioc.ioc_value', statements[0])
        self.assertIn('min(own.ioc_id) AS own_ioc_id', statements[0])

    def test_should_keep_one_link_per_asset_and_ioc_of_its_case(self):
        statements, _ = self._upgrade(repointed=1)
        self.assertIn("WHEN own_ioc_id IS NULL THEN 'removed' "
                      'WHEN own_linked OR row_number() OVER ('
                      'PARTITION BY asset_id, own_ioc_id ORDER BY ioc_asset_link_id) > 1 '
                      "THEN 'duplicate' ELSE 'repointed' END AS action", statements[0])

    def test_should_repoint_the_links_to_the_ioc_of_the_asset_case(self):
        statements, _ = self._upgrade(repointed=1)
        update = self._starting_with(statements, 'UPDATE')
        self.assertIn('SET ioc_id = across.own_ioc_id', update)
        self.assertIn("across.action = 'repointed'", update)

    def test_should_remove_the_links_it_does_not_repoint(self):
        statements, _ = self._upgrade(duplicates=1, removed=[_removed(11, 5, 1, 7, 2)])
        self.assertIn("across.action <> 'repointed'", self._starting_with(statements, 'DELETE'))

    def test_should_log_each_link_removed_for_want_of_an_ioc_of_that_type_and_value(self):
        _, messages = self._upgrade(removed=[_removed(11, 5, 1, 7, 2), _removed(12, 6, 1, 8, 3)])
        self.assertEqual([
            'Removing IOC-asset link 11 across cases: asset 5 of case 1, IOC 7 of case 2; '
            'the asset\'s case has no IOC of that type and value',
            'Removing IOC-asset link 12 across cases: asset 6 of case 1, IOC 8 of case 3; '
            'the asset\'s case has no IOC of that type and value'
        ], messages[:-1])

    def test_should_say_when_the_removed_link_pointed_to_an_ioc_without_a_case(self):
        _, messages = self._upgrade(removed=[_removed(11, 5, 1, 7, None)])
        self.assertIn('Removing IOC-asset link 11 across cases: asset 5 of case 1, IOC 7 of no case; '
                      'the asset\'s case has no IOC of that type and value', messages)

    def test_should_sum_up_what_it_did(self):
        _, messages = self._upgrade(repointed=1, duplicates=1,
                                    removed=[_removed(13, 6, 1, 7, 2), _removed(14, 6, 1, 8, None)])
        self.assertEqual('IOC-asset links across cases: 1 re-pointed to the IOC of the asset\'s case with the same '
                         'type and value, 1 removed as duplicates, 2 removed', messages[-1])

    def test_should_read_the_removed_links_before_removing_them_and_drop_its_table_last(self):
        statements, _ = self._upgrade(repointed=1, removed=[_removed(11, 5, 1, 7, 2)])
        self.assertEqual(['CREATE', 'SELECT', 'ANALYZE', 'UPDATE', 'SELECT', 'DELETE', 'DROP'],
                         [statement.split(' ', 1)[0] for statement in statements])
        self.assertEqual('DROP TABLE IF EXISTS ioc_asset_link_across_cases', statements[-1])

    def test_should_stream_the_removed_links(self):
        options = self.migration._REMOVED_LINKS.get_execution_options()
        self.assertTrue(options['stream_results'])
        self.assertEqual(1000, options['yield_per'])

    def test_should_change_nothing_when_every_link_is_within_its_case(self):
        statements, messages = self._upgrade()
        self.assertEqual(['CREATE', 'SELECT', 'DROP'], [statement.split(' ', 1)[0] for statement in statements])
        self.assertEqual([], messages)

    def test_should_do_nothing_without_the_table(self):
        statements, _ = self._upgrade(has_table=False)
        self.assertEqual([], statements)

    def test_should_take_no_parameters(self):
        for name in ('_CLASSIFY_LINKS', '_COUNT_LINKS', '_REPOINT_LINKS', '_REMOVED_LINKS', '_DELETE_LINKS'):
            self.assertEqual({}, dict(getattr(self.migration, name)._bindparams), name)
