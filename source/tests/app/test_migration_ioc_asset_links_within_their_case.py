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

"""Migration 70c2c637f940 (op / schema probes mocked); what it shares with
6694ae40d64e is tested in test_migration_links_within_their_case."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

import app.alembic.links_within_their_case as shared


_PATH = (Path(__file__).resolve().parents[2] / 'app' / 'alembic' / 'versions'
         / '70c2c637f940_bring_ioc_asset_links_within_their_case.py')


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_70c2c637f940', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sql(statement):
    return ' '.join(str(statement).split())


class TestIocAssetLinksWithinTheirCaseMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()
        self.links = self.migration._IOC_ASSET_LINKS

    def _run(self, step, has_table=True):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', return_value=has_table), \
                patch.object(self.migration, 'links_bring_within_their_case') as bring:
            getattr(self.migration, step)()
        return op, bring

    def test_should_bring_the_links_of_a_case_asset_to_an_ioc_of_another_case_or_of_none(self):
        back_up = _sql(self.links.back_up)
        self.assertIn("SELECT '70c2c637f940', 'ioc_asset_link', link.ioc_asset_link_id, ", back_up)
        self.assertIn('FROM ioc_asset_link AS link JOIN case_assets AS owner ON owner.asset_id = link.asset_id '
                      'JOIN ioc AS linked ON linked.ioc_id = link.ioc_id ', back_up)

    def test_should_look_for_the_ioc_of_the_asset_case_with_the_same_type_and_value(self):
        self.assertIn('LEFT JOIN ioc AS own ON own.case_id = owner.case_id '
                      'AND own.ioc_type_id IS NOT DISTINCT FROM linked.ioc_type_id '
                      'AND own.ioc_value IS NOT DISTINCT FROM linked.ioc_value', _sql(self.links.back_up))

    def test_should_repoint_the_links_to_the_ioc_of_the_asset_case(self):
        self.assertIn('UPDATE ioc_asset_link AS link SET ioc_id = backup.target_id', _sql(self.links.repoint))

    def test_should_log_each_removed_link_with_the_case_of_its_asset_and_ioc(self):
        removed_links = _sql(self.links.removed_links)
        self.assertIn('LEFT JOIN case_assets AS owner ON owner.asset_id = ', removed_links)
        self.assertIn('LEFT JOIN ioc AS linked ON linked.ioc_id = ', removed_links)

    def test_should_word_each_removed_link(self):
        bind = MagicMock()
        bind.execute.return_value.one.return_value = SimpleNamespace(duplicates=1, removed=1)
        bind.execute.return_value.scalar_one.return_value = 0
        bind.execute.return_value.all.return_value = [
            SimpleNamespace(id=1, action='duplicate', link_id=5, target_id=4, owner_id=3, owner_case_id=1,
                            linked_id=6, linked_case_id=2),
            SimpleNamespace(id=2, action='removed', link_id=7, target_id=None, owner_id=3, owner_case_id=1,
                            linked_id=8, linked_case_id=None),
        ]
        log = MagicMock()
        with patch.object(shared, '_log', log):
            shared.links_bring_within_their_case(bind, [self.links])
        self.assertEqual([
            'IOC-asset link 5 across cases removed: asset 3 of case 1, IOC 6 of case 2; '
            'the asset is linked to IOC 4 of its case already',
            'IOC-asset link 7 across cases removed: asset 3 of case 1, IOC 8 of no case; '
            'the asset\'s case has no IOC of that type and value',
        ], [call.args[0] for call in log.warning.call_args_list][:2])

    def test_should_sum_up_what_it_did(self):
        bind = MagicMock()
        bind.execute.return_value.one.return_value = SimpleNamespace(duplicates=1, removed=2)
        bind.execute.return_value.scalar_one.return_value = 1
        bind.execute.return_value.all.return_value = []
        log = MagicMock()
        with patch.object(shared, '_log', log):
            shared.links_bring_within_their_case(bind, [self.links])
        log.warning.assert_called_once_with(
            'IOC-asset links across cases: 1 re-pointed to the IOC of the asset\'s case with the same type and '
            'value, 1 removed as duplicates, 2 removed')

    def test_should_bring_the_links_within_their_case_on_upgrade(self):
        op, bring = self._run('upgrade')
        bring.assert_called_once_with(op.get_bind.return_value, [self.links])

    def test_should_do_nothing_on_downgrade(self):
        op, bring = self._run('downgrade')
        op.get_bind.assert_not_called()
        bring.assert_not_called()

    def test_should_do_nothing_without_the_table(self):
        _, bring = self._run('upgrade', has_table=False)
        bring.assert_not_called()
