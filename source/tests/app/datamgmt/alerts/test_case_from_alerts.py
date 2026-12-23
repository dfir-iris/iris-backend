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

"""Case-level deduplication and per-alert timeline links during escalation."""

from datetime import datetime
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import call
from unittest.mock import patch

from app.datamgmt.alerts import alerts_db
from app.models.assets import CaseAssets
from app.models.iocs import Ioc


def _ioc(row, value='example.org', kind=1):
    return SimpleNamespace(case_id=None, ioc_id=row, ioc_uuid=f'ioc-{row}', ioc_value=value, ioc_type_id=kind)


def _asset(row, name='workstation', kind=1):
    return SimpleNamespace(case_id=None, asset_id=row, asset_uuid=f'asset-{row}', asset_name=name, asset_type_id=kind)


def _alert(row, iocs, assets):
    return SimpleNamespace(
        alert_id=row, alert_customer_id=1, alert_classification_id=1, cases=[], iocs=iocs, assets=assets,
        alert_title=f'Alert {row}', alert_description='', alert_source='test', alert_source_content={},
        alert_source_event_time=datetime(2026, 1, 1), alert_tags=''
    )


class TestCaseFromAlerts(TestCase):
    def setUp(self):
        for name in (
            'db', 'Cases', 'case_db_save', 'iris_current_user', 'get_case_state_by_name', 'build_mention_span',
            'add_ioc', 'get_unspecified_analysis_status_id', 'create_asset', 'set_ioc_links',
            'get_unspecified_event_category', 'EventSchema', 'add_obj_history_entry',
            'update_timeline_state', 'update_event_assets', 'update_event_iocs'
        ):
            mock = patch.object(alerts_db, name)
            mock.start()
            self.addCleanup(mock.stop)

        alerts_db.Cases.return_value.case_id = 7
        alerts_db.iris_current_user.id = 8
        alerts_db.build_mention_span.return_value = 'alert'
        alerts_db.create_asset.side_effect = lambda asset, **_kwargs: asset
        alerts_db.EventSchema.return_value.load.side_effect = [
            SimpleNamespace(event_id=11), SimpleNamespace(event_id=12)
        ]

    def _create(self, alerts, iocs, assets, events=False):
        return alerts_db.create_case_from_alerts(
            alerts, iocs, assets, case_title='Case', note='', import_as_event=events, case_tags='', template_id=None
        )

    def test_shared_records_keep_per_alert_events_and_the_union_of_asset_links(self):
        first = _alert(1, [_ioc(1), _ioc(2, 'first.example')], [_asset(4)])
        second = _alert(2, [_ioc(3), _ioc(5, 'second.example')], [_asset(6), _asset(7, 'laptop')])
        case = self._create(
            [first, second], ['ioc-1', 'ioc-2', 'ioc-3', 'ioc-5'], ['asset-4', 'asset-6', 'asset-7'], events=True
        )

        self.assertEqual(first.cases, [case])
        self.assertEqual(second.cases, [case])
        self.assertEqual(alerts_db.add_ioc.call_count, 3)
        self.assertEqual(alerts_db.create_asset.call_count, 2)
        self.assertEqual(alerts_db.update_event_iocs.call_args_list, [call(11, 7, [1, 2]), call(12, 7, [1, 5])])
        self.assertEqual(alerts_db.update_event_assets.call_args_list, [
            call(11, 7, [4], [1, 2], False), call(12, 7, [4, 7], [1, 5], False)
        ])
        self.assertEqual(alerts_db.set_ioc_links.call_count, 2)
        links = {asset: set(iocs) for iocs, asset in (c.args for c in alerts_db.set_ioc_links.call_args_list)}
        self.assertEqual(links, {4: {1, 2, 5}, 7: {1, 5}})

    def test_selection_precedes_deduplication_and_types_remain_distinct(self):
        one = _alert(1, [_ioc(1)], [_asset(4)])
        two = _alert(2, [_ioc(2), _ioc(3, kind=2)], [_asset(5), _asset(6, kind=2)])
        self._create([one, two], ['ioc-2', 'ioc-2', 'ioc-3'], ['asset-5', 'asset-5', 'asset-6'])
        self.assertEqual([c.args[0].ioc_id for c in alerts_db.add_ioc.call_args_list], [2, 3])
        self.assertEqual([c.kwargs['asset'].asset_id for c in alerts_db.create_asset.call_args_list], [5, 6])
        self.assertEqual(alerts_db.set_ioc_links.call_count, 2)
        alerts_db.EventSchema.assert_not_called()

    def test_same_record_on_both_alerts_is_imported_once_without_events(self):
        item, asset = _ioc(1), _asset(4)
        self._create([_alert(1, [item], [asset]), _alert(2, [item], [asset])],
                     ['ioc-1', 'ioc-1'], ['asset-4', 'asset-4'])
        alerts_db.add_ioc.assert_called_once_with(item, 8, 7)
        alerts_db.create_asset.assert_called_once_with(asset=asset, caseid=7, user_id=8)
        alerts_db.set_ioc_links.assert_called_once_with([1], 4)

    def test_no_selection_imports_nothing(self):
        self._create([_alert(1, [_ioc(1)], [_asset(4)])], None, [])
        alerts_db.add_ioc.assert_not_called()
        alerts_db.create_asset.assert_not_called()
        alerts_db.set_ioc_links.assert_not_called()

    def test_equivalent_rows_in_one_alert_appear_once_in_its_event(self):
        alert = _alert(1, [_ioc(2), _ioc(1)], [_asset(4), _asset(3)])
        self._create([alert], ['ioc-1', 'ioc-2', 'ioc-1'], ['asset-3', 'asset-4', 'asset-3'], events=True)
        alerts_db.update_event_iocs.assert_called_once_with(11, 7, [1])
        alerts_db.update_event_assets.assert_called_once_with(11, 7, [3], [1], False)
        alerts_db.set_ioc_links.assert_called_once_with([1], 3)

    def test_shared_uuid_does_not_override_type_identity(self):
        first, second = _ioc(1), _ioc(2, kind=2)
        second.ioc_uuid = first.ioc_uuid
        self._create([_alert(1, [first, second], [])], ['ioc-1'], [])
        self.assertEqual([c.args[0].ioc_id for c in alerts_db.add_ioc.call_args_list], [1, 2])

    def test_missing_names_do_not_combine_unrelated_rows(self):
        alert = _alert(1, [_ioc(1, None), _ioc(2, None)], [_asset(3, ''), _asset(4, '')])
        self._create([alert], ['ioc-1', 'ioc-2'], ['asset-3', 'asset-4'])
        self.assertEqual(alerts_db.add_ioc.call_count, 2)
        self.assertEqual(alerts_db.create_asset.call_count, 2)

    def test_existing_case_ownership_is_preserved(self):
        item = Ioc(ioc_id=1, ioc_value='example.org', ioc_type_id=1, case_id=22)
        asset = CaseAssets(asset_id=4, asset_name='workstation', asset_type_id=1, case_id=22)
        item.ioc_uuid = 'ioc-1'
        asset.asset_uuid = 'asset-4'
        asset.analysis_status_id = 3
        alerts_db.get_unspecified_analysis_status_id.return_value = 9

        def save_ioc(ioc, user_id, case_id):
            self.assertIsNone(ioc.ioc_id)
            self.assertEqual((ioc.ioc_value, ioc.ioc_uuid), ('example.org', 'ioc-1'))
            ioc.case_id = case_id
            ioc.ioc_id = 101

        def save_asset(asset, caseid, user_id):
            self.assertIsNone(asset.asset_id)
            self.assertEqual((asset.asset_name, asset.asset_uuid), ('workstation', 'asset-4'))
            self.assertEqual(asset.analysis_status_id, 9)
            asset.case_id = caseid
            asset.asset_id = 104
            return asset

        alerts_db.add_ioc.side_effect = save_ioc
        alerts_db.create_asset.side_effect = save_asset
        self._create([_alert(1, [item], [asset])], ['ioc-1'], ['asset-4'], events=True)
        self.assertEqual(asset.analysis_status_id, 3)
        alerts_db.update_event_assets.assert_called_once_with(11, 7, [104], [101], False)
        alerts_db.update_event_iocs.assert_called_once_with(11, 7, [101])
        self.assertEqual((item.case_id, item.ioc_id), (22, 1))
        self.assertEqual((asset.case_id, asset.asset_id), (22, 4))
        alerts_db.set_ioc_links.assert_called_once_with([101], 104)
