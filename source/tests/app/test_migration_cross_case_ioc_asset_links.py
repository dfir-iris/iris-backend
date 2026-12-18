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
         / '70c2c637f940_remove_cross_case_ioc_asset_links.py')

_CROSS_CASE = 'asset.case_id <> ioc.case_id'


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_70c2c637f940', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _link(link_id, asset_id, asset_case_id, ioc_id, ioc_case_id):
    return SimpleNamespace(ioc_asset_link_id=link_id, asset_id=asset_id, asset_case_id=asset_case_id,
                           ioc_id=ioc_id, ioc_case_id=ioc_case_id)


class TestRemoveCrossCaseIocAssetLinksMigration(TestCase):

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
        statements = [' '.join(str(call.args[0]).split()) for call in bind.execute.call_args_list]
        return statements, log

    def test_should_delete_the_links_between_an_asset_and_an_ioc_of_another_case(self):
        statements, _ = self._upgrade([_link(11, 5, 1, 7, 2)])
        self.assertEqual(2, len(statements))
        self.assertTrue(statements[1].startswith('DELETE FROM ioc_asset_link'))
        self.assertIn(_CROSS_CASE, statements[1])

    def test_should_select_and_delete_the_same_links(self):
        statements, _ = self._upgrade([_link(11, 5, 1, 7, 2)])
        self.assertTrue(statements[0].startswith('SELECT'))
        self.assertIn(_CROSS_CASE, statements[0])

    def test_should_log_each_link_before_deleting_it(self):
        _, log = self._upgrade([_link(11, 5, 1, 7, 2), _link(12, 6, 3, 8, 4)])
        messages = [call.args[0] for call in log.warning.call_args_list]
        self.assertIn('Removing IOC-asset link 11 across cases: asset 5 of case 1, IOC 7 of case 2', messages)
        self.assertIn('Removing IOC-asset link 12 across cases: asset 6 of case 3, IOC 8 of case 4', messages)
        self.assertIn('Removed 2 IOC-asset link(s) across cases', messages)

    def test_should_delete_nothing_when_every_link_is_within_its_case(self):
        statements, log = self._upgrade([])
        self.assertEqual(1, len(statements))
        log.warning.assert_not_called()

    def test_should_do_nothing_without_the_table(self):
        statements, _ = self._upgrade([], has_table=False)
        self.assertEqual([], statements)
