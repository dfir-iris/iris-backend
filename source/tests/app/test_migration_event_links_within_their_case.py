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

"""Migration 6694ae40d64e (op / schema probes mocked); what it shares with
70c2c637f940 is tested in test_migration_links_within_their_case."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

import app.alembic.links_within_their_case as shared


_PATH = (Path(__file__).resolve().parents[2] / 'app' / 'alembic' / 'versions'
         / '6694ae40d64e_bring_event_links_within_their_case.py')


def _load_migration():
    spec = importlib.util.spec_from_file_location('_migration_6694ae40d64e', _PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sql(statement):
    return ' '.join(str(statement).split())


class TestEventLinksWithinTheirCaseMigration(TestCase):

    def setUp(self):
        self.migration = _load_migration()
        self.assets = self.migration._EVENT_ASSETS
        self.iocs = self.migration._EVENT_IOCS

    def _run(self, step, tables=('cases_events', 'case_events_assets', 'case_events_ioc')):
        op = MagicMock()
        with patch.object(self.migration, 'op', op), \
                patch.object(self.migration, '_has_table', side_effect=lambda table: table in tables), \
                patch.object(self.migration, 'links_bring_within_their_case') as bring, \
                patch.object(self.migration, 'links_restore') as restore:
            getattr(self.migration, step)()
        return op.get_bind.return_value, bring, restore

    def _summary(self, links):
        bind = MagicMock()
        bind.execute.return_value.one.return_value = SimpleNamespace(duplicates=1, removed=1)
        bind.execute.return_value.scalar_one.side_effect = [2, False]
        log = MagicMock()
        with patch.object(shared, '_log', log):
            shared.links_bring_within_their_case(bind, [links])
        return log.warning.call_args.args[0]

    def test_should_bring_the_links_of_an_event_to_an_asset_or_ioc_of_another_case_or_of_none(self):
        assets, iocs = _sql(self.assets.back_up), _sql(self.iocs.back_up)
        self.assertIn("SELECT '6694ae40d64e', 'case_events_assets', link.id, ", assets)
        self.assertIn('FROM case_events_assets AS link JOIN cases_events AS owner ON owner.event_id = link.event_id '
                      'JOIN case_assets AS linked ON linked.asset_id = link.asset_id ', assets)
        self.assertIn("SELECT '6694ae40d64e', 'case_events_ioc', link.id, ", iocs)
        self.assertIn('FROM case_events_ioc AS link JOIN cases_events AS owner ON owner.event_id = link.event_id '
                      'JOIN ioc AS linked ON linked.ioc_id = link.ioc_id ', iocs)

    def test_should_look_for_the_asset_of_the_event_case_with_the_same_type_and_name(self):
        self.assertIn('LEFT JOIN case_assets AS own ON own.case_id = owner.case_id '
                      'AND own.asset_type_id IS NOT DISTINCT FROM linked.asset_type_id '
                      'AND own.asset_name IS NOT DISTINCT FROM linked.asset_name', _sql(self.assets.back_up))

    def test_should_look_for_the_ioc_of_the_event_case_with_the_same_type_and_value(self):
        self.assertIn('LEFT JOIN ioc AS own ON own.case_id = owner.case_id '
                      'AND own.ioc_type_id IS NOT DISTINCT FROM linked.ioc_type_id '
                      'AND own.ioc_value IS NOT DISTINCT FROM linked.ioc_value', _sql(self.iocs.back_up))

    def test_should_repoint_the_links_keeping_their_role(self):
        self.assertIn('UPDATE case_events_assets AS link SET asset_id = backup.target_id FROM',
                      _sql(self.assets.repoint))
        self.assertIn('UPDATE case_events_ioc AS link SET ioc_id = backup.target_id FROM', _sql(self.iocs.repoint))

    def test_should_only_put_back_a_removed_link_while_its_event_case_and_asset_or_ioc_exist(self):
        for links, linked in ((self.assets, 'case_assets AS referenced WHERE referenced.asset_id'),
                              (self.iocs, 'ioc AS referenced WHERE referenced.ioc_id')):
            restore_removed = _sql(links.restore_removed)
            self.assertIn(f'jsonb_populate_record(NULL::{links.table}, backup.original)', restore_removed)
            for referenced in ('cases_events AS referenced WHERE referenced.event_id',
                               'cases AS referenced WHERE referenced.case_id', linked):
                self.assertIn(f'FROM {referenced} = ', restore_removed)

    def test_should_sum_up_what_it_did_for_each_kind(self):
        self.assertEqual(
            'Event-asset links across cases: 2 re-pointed to the asset of the event\'s case with the same type and '
            'name, 1 removed as duplicates, 1 removed; each kept as it was in migration_link_backup '
            '(link_table \'case_events_assets\', revision 6694ae40d64e), which the downgrade restores it from',
            self._summary(self.assets))
        self.assertEqual(
            'Event-IOC links across cases: 2 re-pointed to the IOC of the event\'s case with the same type and '
            'value, 1 removed as duplicates, 1 removed; each kept as it was in migration_link_backup '
            '(link_table \'case_events_ioc\', revision 6694ae40d64e), which the downgrade restores it from',
            self._summary(self.iocs))

    def test_should_bring_the_links_within_their_case_on_upgrade(self):
        bind, bring, restore = self._run('upgrade')
        bring.assert_called_once_with(bind, [self.assets, self.iocs])
        restore.assert_not_called()

    def test_should_restore_the_links_on_downgrade(self):
        bind, bring, restore = self._run('downgrade')
        restore.assert_called_once_with(bind, [self.assets, self.iocs])
        bring.assert_not_called()

    def test_should_skip_a_link_table_that_does_not_exist(self):
        for step in ('upgrade', 'downgrade'):
            bind, bring, restore = self._run(step, tables=('cases_events', 'case_events_ioc'))
            (bring if step == 'upgrade' else restore).assert_called_once_with(bind, [self.iocs])

    def test_should_do_nothing_without_the_events(self):
        for step in ('upgrade', 'downgrade'):
            _, bring, restore = self._run(step, tables=('case_events_assets', 'case_events_ioc'))
            bring.assert_not_called()
            restore.assert_not_called()
