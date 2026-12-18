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


def _link(link_id, asset_id, asset_case_id, ioc_id, ioc_case_id, own_ioc_id=None, own_linked=False):
    return SimpleNamespace(ioc_asset_link_id=link_id, asset_id=asset_id, asset_case_id=asset_case_id,
                           ioc_id=ioc_id, ioc_case_id=ioc_case_id, own_ioc_id=own_ioc_id, own_linked=own_linked)


class TestIocAssetLinksWithinTheirCaseMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()

    def _upgrade(self, links, has_table=True):
        bind = MagicMock()
        bind.execute.return_value.fetchall.return_value = links
        op = MagicMock()
        op.get_bind.return_value = bind
        log = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=has_table), \
                patch.object(self.migration, '_log', log):
            self.migration.upgrade()
        executed = {}
        for call in bind.execute.call_args_list:
            statement = ' '.join(str(call.args[0]).split())
            executed[statement.split(' ', 1)[0]] = (statement, call.args[1] if len(call.args) > 1 else None)
        return executed, [call.args[0] for call in log.warning.call_args_list]

    def test_should_repoint_a_link_to_the_ioc_of_the_asset_case_with_the_same_type_and_value(self):
        executed, _ = self._upgrade([_link(11, 5, 1, 7, 2, own_ioc_id=9)])
        self.assertEqual({'link_ids': [11], 'ioc_ids': [9]}, executed['UPDATE'][1])
        self.assertNotIn('DELETE', executed)

    def test_should_remove_a_link_when_the_asset_case_has_no_ioc_of_that_type_and_value(self):
        executed, messages = self._upgrade([_link(11, 5, 1, 7, 2)])
        self.assertEqual({'link_ids': [11]}, executed['DELETE'][1])
        self.assertNotIn('UPDATE', executed)
        self.assertIn('Removing IOC-asset link 11 across cases: asset 5 of case 1, IOC 7 of case 2; '
                      'the asset\'s case has no IOC of that type and value', messages)

    def test_should_remove_a_link_when_the_asset_is_already_linked_to_the_ioc_of_its_case(self):
        executed, messages = self._upgrade([_link(11, 5, 1, 7, 2, own_ioc_id=9, own_linked=True)])
        self.assertEqual({'link_ids': [11]}, executed['DELETE'][1])
        self.assertNotIn('UPDATE', executed)
        self.assertFalse(any(message.startswith('Removing IOC-asset link') for message in messages))

    def test_should_repoint_only_the_first_of_two_links_of_an_asset_to_the_same_value(self):
        executed, _ = self._upgrade([_link(11, 5, 1, 7, 2, own_ioc_id=9), _link(12, 5, 1, 8, 3, own_ioc_id=9)])
        self.assertEqual({'link_ids': [11], 'ioc_ids': [9]}, executed['UPDATE'][1])
        self.assertEqual({'link_ids': [12]}, executed['DELETE'][1])

    def test_should_repoint_the_links_of_two_assets_to_the_same_ioc(self):
        executed, _ = self._upgrade([_link(11, 5, 1, 7, 2, own_ioc_id=9), _link(12, 6, 1, 7, 2, own_ioc_id=9)])
        self.assertEqual({'link_ids': [11, 12], 'ioc_ids': [9, 9]}, executed['UPDATE'][1])
        self.assertNotIn('DELETE', executed)

    def test_should_say_when_the_removed_link_pointed_to_an_ioc_without_a_case(self):
        _, messages = self._upgrade([_link(11, 5, 1, 7, None)])
        self.assertIn('Removing IOC-asset link 11 across cases: asset 5 of case 1, IOC 7 of no case; '
                      'the asset\'s case has no IOC of that type and value', messages)

    def test_should_sum_up_what_it_did(self):
        _, messages = self._upgrade([
            _link(11, 5, 1, 7, 2, own_ioc_id=9),
            _link(12, 5, 1, 8, 2, own_ioc_id=10, own_linked=True),
            _link(13, 6, 1, 7, 2),
            _link(14, 6, 1, 8, None)
        ])
        self.assertEqual('IOC-asset links across cases: 1 re-pointed to the IOC of the asset\'s case with the same '
                         'type and value, 1 removed as duplicates, 2 removed', messages[-1])

    def test_should_select_the_links_of_a_case_asset_to_an_ioc_of_another_case_or_of_none(self):
        executed, _ = self._upgrade([])
        statement = executed['SELECT'][0]
        self.assertIn('asset.case_id IS NOT NULL', statement)
        self.assertIn('ioc.case_id IS DISTINCT FROM asset.case_id', statement)

    def test_should_change_nothing_when_every_link_is_within_its_case(self):
        executed, messages = self._upgrade([])
        self.assertEqual(['SELECT'], list(executed))
        self.assertEqual([], messages)

    def test_should_do_nothing_without_the_table(self):
        executed, _ = self._upgrade([], has_table=False)
        self.assertEqual({}, executed)

    def test_should_bind_the_parameters_it_passes(self):
        self.assertEqual({'link_ids', 'ioc_ids'}, set(self.migration._REPOINT_LINKS._bindparams))
        self.assertEqual({'link_ids'}, set(self.migration._DELETE_LINKS._bindparams))
        self.assertEqual(set(), set(self.migration._LINKS_ACROSS_CASES._bindparams))
