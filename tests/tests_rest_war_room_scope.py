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

"""Integration tests for `/api/v2/war-rooms/<id>/scope`."""

from unittest import TestCase

from iris import Iris
from iris import IRIS_CASE_ACCESS_LEVEL_READ_ONLY
from iris import IRIS_PERMISSION_ASSET_MANAGER_READ
from iris import IRIS_PERMISSION_ASSET_MANAGER_WRITE

_WAR_ROOMS_READ_WRITE = 0x8000 | 0x10000


class TestsRestWarRoomScope(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _room(self, name='Scope Room'):
        return self._subject.create('/api/v2/war-rooms', {'name': name}).json()['war_room_id']

    def _attach_case(self, room_id):
        case_id = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases', {'case_id': case_id})
        return case_id

    def _asset(self, case_id, name):
        return self._subject.create(f'/api/v2/cases/{case_id}/assets',
                                    {'asset_type_id': 1, 'asset_name': name}).json()['asset_id']

    def _ioc(self, case_id, value):
        return self._subject.create(f'/api/v2/cases/{case_id}/iocs',
                                    {'ioc_type_id': 1, 'ioc_tlp_id': 2, 'ioc_value': value}).json()['ioc_id']

    def _member(self, room_id):
        member = self._subject.create_dummy_user(permissions=_WAR_ROOMS_READ_WRITE)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/members', {'user_id': member.get_identifier()})
        return member

    def _flag_id(self):
        # Other suites may apply presets: pick any flag without extra requirements.
        flags = self._subject.get('/api/v2/manage/asset-flags').json()
        return next(flag['id'] for flag in flags
                    if not flag['requires_reason'] and not flag['requires_decision'])

    def test_list_assets_should_filter_by_customer(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        customer_id = self._subject.create_dummy_customer()
        other_case_id = self._subject.create_dummy_case(customer_id)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases', {'case_id': other_case_id})
        self._asset(case_id, 'DC01')
        asset_id = self._asset(other_case_id, 'DC02')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/assets?customer_id={customer_id}')
        self.assertEqual(200, response.status_code)
        self.assertEqual([asset_id], [asset['asset_id'] for asset in response.json()['data']])

    def test_list_customers_should_group_the_attached_cases(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        customer_id = self._subject.create_dummy_customer()
        other_case_id = self._subject.create_dummy_case(customer_id)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases', {'case_id': other_case_id})
        self._asset(other_case_id, 'DC01')
        self._asset(other_case_id, 'DC02')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/customers')
        self.assertEqual(200, response.status_code)
        customers = {entry['customer_id']: entry for entry in response.json()['data']}
        self.assertEqual(2, len(customers))
        self.assertEqual([other_case_id], [case['case_id'] for case in customers[customer_id]['cases']])
        self.assertEqual(2, customers[customer_id]['assets'])
        other = next(entry for c, entry in customers.items() if c != customer_id)
        self.assertEqual([case_id], [case['case_id'] for case in other['cases']])
        self.assertEqual(0, other['assets'])

    def test_list_customers_should_return_403_when_user_is_not_a_member(self):
        room_id = self._room()
        user = self._subject.create_dummy_user()
        response = user.get(f'/api/v2/war-rooms/{room_id}/scope/customers')
        self.assertEqual(403, response.status_code)

    def test_list_assets_should_return_assets_of_attached_cases(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'DC01')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/assets')
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertFalse(body['truncated'])
        self.assertEqual(5000, body['limit'])
        self.assertEqual([case_id], [case['case_id'] for case in body['cases']])
        self.assertEqual(1, len(body['data']))
        asset = body['data'][0]
        self.assertEqual(asset_id, asset['asset_id'])
        self.assertEqual(case_id, asset['case_id'])
        self.assertEqual('1:dc01', asset['group_key'])
        self.assertEqual(0, asset['ioc_count'])

    def test_list_assets_should_ignore_assets_of_unattached_cases(self):
        room_id = self._room()
        self._attach_case(room_id)
        other_case_id = self._subject.create_dummy_case()
        self._asset(other_case_id, 'not-in-scope')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/assets')
        self.assertNotIn('not-in-scope', response.text)

    def test_list_iocs_should_return_iocs_of_attached_cases(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        ioc_id = self._ioc(case_id, '8.8.8.8')
        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs').json()
        self.assertEqual([ioc_id], [ioc['ioc_id'] for ioc in body['data']])

    def test_list_iocs_should_group_the_same_indicator_across_cases(self):
        room_id = self._room()
        first_case_id = self._attach_case(room_id)
        second_case_id = self._attach_case(room_id)
        self._ioc(first_case_id, 'Evil-Host.example')
        self._ioc(second_case_id, 'evil-host.example')
        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs').json()
        self.assertEqual(1, len({ioc['group_key'] for ioc in body['data']}))

    def test_push_asset_should_create_then_report_exists(self):
        room_id = self._room()
        source_case_id = self._attach_case(room_id)
        target_case_id = self._attach_case(room_id)
        asset_id = self._asset(source_case_id, 'srv-push')
        body = {'asset_ids': [asset_id], 'case_ids': [target_case_id]}

        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/push', body)
        self.assertEqual(200, response.status_code)
        row = response.json()['results'][0]
        self.assertEqual('created', row['status'])
        new_asset_id = row['new_asset_id']
        response = self._subject.get(f'/api/v2/cases/{target_case_id}/assets/{new_asset_id}')
        self.assertEqual('srv-push', response.json()['asset_name'])

        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/push', body)
        row = response.json()['results'][0]
        self.assertEqual('exists', row['status'])
        self.assertEqual(new_asset_id, row['existing_asset_id'])

    def test_push_asset_to_unattached_case_should_be_denied(self):
        room_id = self._room()
        source_case_id = self._attach_case(room_id)
        outside_case_id = self._subject.create_dummy_case()
        asset_id = self._asset(source_case_id, 'srv-outside')
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/push',
                                        {'asset_ids': [asset_id], 'case_ids': [outside_case_id]})
        self.assertEqual(200, response.status_code)
        self.assertEqual('denied', response.json()['results'][0]['status'])
        assets = self._subject.get(f'/api/v2/cases/{outside_case_id}/assets').json()['data']
        self.assertEqual([], assets)

    def test_push_ioc_should_create_then_report_exists(self):
        room_id = self._room()
        source_case_id = self._attach_case(room_id)
        target_case_id = self._attach_case(room_id)
        ioc_id = self._ioc(source_case_id, '1.1.1.1')
        body = {'ioc_ids': [ioc_id], 'case_ids': [target_case_id]}
        first = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/iocs/push', body).json()
        self.assertEqual('created', first['results'][0]['status'])
        second = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/iocs/push', body).json()
        self.assertEqual('exists', second['results'][0]['status'])

    def test_push_ioc_should_report_exists_for_the_same_value_in_another_case(self):
        room_id = self._room()
        source_case_id = self._attach_case(room_id)
        target_case_id = self._attach_case(room_id)
        ioc_id = self._ioc(source_case_id, 'Bad-Domain.example')
        existing_id = self._ioc(target_case_id, 'bad-domain.example')
        body = {'ioc_ids': [ioc_id], 'case_ids': [target_case_id]}
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/iocs/push', body).json()
        self.assertEqual('exists', response['results'][0]['status'])
        self.assertEqual(existing_id, response['results'][0]['existing_ioc_id'])

    def test_create_asset_should_create_in_every_target_case(self):
        room_id = self._room()
        first_case_id = self._attach_case(room_id)
        second_case_id = self._attach_case(room_id)
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets', {
            'asset': {'asset_name': 'new-host', 'asset_type_id': 1},
            'case_ids': [first_case_id, second_case_id],
        })
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual(['created', 'created'], [row['status'] for row in body['results']])
        self.assertEqual(1, len(body['customers']))

    def test_create_asset_with_invalid_payload_should_return_400(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets', {
            'asset': {'asset_name': 'x', 'asset_type_id': 'one'}, 'case_ids': [case_id],
        })
        self.assertEqual(400, response.status_code)

    def test_member_without_case_access_should_see_nothing_from_that_case(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        self._asset(case_id, 'secret-host')
        self._ioc(case_id, '9.9.9.9')
        member = self._member(room_id)
        assets = member.get(f'/api/v2/war-rooms/{room_id}/scope/assets')
        self.assertEqual(200, assets.status_code)
        self.assertEqual([], assets.json()['data'])
        self.assertEqual([], assets.json()['cases'])
        self.assertNotIn('secret-host', assets.text)
        iocs = member.get(f'/api/v2/war-rooms/{room_id}/scope/iocs')
        self.assertNotIn('9.9.9.9', iocs.text)
        export = member.get(f'/api/v2/war-rooms/{room_id}/scope/iocs/export', {'format': 'txt'})
        self.assertEqual(200, export.status_code)
        self.assertNotIn('9.9.9.9', export.text)

    def test_member_without_case_access_should_not_push_from_that_case(self):
        room_id = self._room()
        source_case_id = self._attach_case(room_id)
        target_case_id = self._attach_case(room_id)
        asset_id = self._asset(source_case_id, 'secret-host')
        member = self._member(room_id)
        response = member.create(f'/api/v2/war-rooms/{room_id}/scope/assets/push',
                                 {'asset_ids': [asset_id], 'case_ids': [target_case_id]})
        self.assertEqual(200, response.status_code)
        self.assertEqual('denied', response.json()['results'][0]['status'])
        self.assertNotIn('secret-host', response.text)

    def test_user_without_war_room_access_should_get_403(self):
        room_id = self._room()
        user = self._subject.create_dummy_user()
        self.assertEqual(403, user.get(f'/api/v2/war-rooms/{room_id}/scope/assets').status_code)

    def test_staging_lifecycle(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/staging', {
            'object_type': 'asset',
            'payload': {'asset_name': 'staged-host', 'asset_type_id': 1},
            'proposed_case_ids': [case_id],
            'note': 'seen in chat',
        })
        self.assertEqual(201, response.status_code)
        staged_id = response.json()['id']

        staged = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/staging').json()
        self.assertEqual([staged_id], [row['id'] for row in staged])

        response = self._subject.patch(f'/api/v2/war-rooms/{room_id}/scope/staging/{staged_id}',
                                       {'note': 'updated'})
        self.assertEqual('updated', response.json()['note'])

        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/staging/{staged_id}/push', {})
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual('created', body['results'][0]['status'])
        self.assertTrue(body['staged_deleted'])
        self.assertEqual([], self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/staging').json())

    def test_staging_invalid_payload_should_return_400(self):
        room_id = self._room()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/staging',
                                        {'object_type': 'asset', 'payload': {'asset_name': 'x'}})
        self.assertEqual(400, response.status_code)

    def test_delete_staged_object(self):
        room_id = self._room()
        staged_id = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/staging', {
            'object_type': 'ioc', 'payload': {'ioc_value': '2.2.2.2', 'ioc_type_id': 1},
        }).json()['id']
        response = self._subject.delete(f'/api/v2/war-rooms/{room_id}/scope/staging/{staged_id}')
        self.assertEqual(204, response.status_code)
        response = self._subject.delete(f'/api/v2/war-rooms/{room_id}/scope/staging/{staged_id}')
        self.assertEqual(404, response.status_code)

    def test_bulk_flag_should_update_then_report_unchanged(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-flag')
        outside_case_id = self._subject.create_dummy_case()
        outside_asset_id = self._asset(outside_case_id, 'srv-outside')
        flag_id = self._flag_id()
        body = {'asset_ids': [asset_id, outside_asset_id], 'flag_id': flag_id}

        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags', body)
        self.assertEqual(200, response.status_code)
        statuses = {row['asset_id']: row['status'] for row in response.json()['results']}
        self.assertEqual({asset_id: 'updated', outside_asset_id: 'denied'}, statuses)

        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags', body)
        statuses = {row['asset_id']: row['status'] for row in response.json()['results']}
        self.assertEqual('unchanged', statuses[asset_id])

        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertEqual([flag_id], [entry['flag_id'] for entry in asset['flags']])
        outside = self._subject.get(f'/api/v2/cases/{outside_case_id}/assets/{outside_asset_id}').json()
        self.assertEqual([], outside['flags'])

    def test_bulk_flag_clear_should_remove_the_flag(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-flag')
        flag_id = self._flag_id()
        path = f'/api/v2/war-rooms/{room_id}/scope/assets/flags'
        self._subject.create(path, {'asset_ids': [asset_id], 'flag_id': flag_id})

        response = self._subject.create(path, {'asset_ids': [asset_id], 'flag_id': flag_id, 'action': 'clear'})
        self.assertEqual(200, response.status_code)
        self.assertEqual(['updated'], [row['status'] for row in response.json()['results']])
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertEqual([], asset['flags'])

        history = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}/flag-history').json()
        self.assertEqual(['cleared', 'set'], [entry['action'] for entry in history])
        self.assertEqual(room_id, history[0]['war_room_id'])

    def _plain_flag_ids(self, count):
        flags = self._subject.get('/api/v2/manage/asset-flags').json()
        ids = [flag['id'] for flag in flags if not flag['requires_reason'] and not flag['requires_decision']]
        if len(ids) < count:
            self.skipTest(f'needs {count} flags without reason or decision requirement')
        return ids[:count]

    def test_bulk_flag_should_set_and_clear_several_flags(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-flags')
        flag_ids = self._plain_flag_ids(2)
        path = f'/api/v2/war-rooms/{room_id}/scope/assets/flags'

        response = self._subject.create(path, {'asset_ids': [asset_id], 'flag_ids': flag_ids})
        self.assertEqual(200, response.status_code)
        self.assertEqual(['updated'], [row['status'] for row in response.json()['results']])
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertEqual(sorted(flag_ids), sorted(entry['flag_id'] for entry in asset['flags']))

        response = self._subject.create(path, {'asset_ids': [asset_id], 'flag_ids': flag_ids, 'action': 'clear'})
        self.assertEqual(['updated'], [row['status'] for row in response.json()['results']])
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertEqual([], asset['flags'])

    def test_bulk_flag_with_several_flags_should_respect_case_access(self):
        room_id = self._room()
        writable_case_id = self._attach_case(room_id)
        read_only_case_id = self._attach_case(room_id)
        hidden_case_id = self._attach_case(room_id)
        writable_asset_id = self._asset(writable_case_id, 'srv-writable')
        read_only_asset_id = self._asset(read_only_case_id, 'srv-read-only')
        hidden_asset_id = self._asset(hidden_case_id, 'srv-hidden')
        flag_ids = self._plain_flag_ids(2)
        member = self._member(room_id)
        self._subject.grant_case_access(member, writable_case_id)
        self._subject.grant_case_access(member, read_only_case_id, IRIS_CASE_ACCESS_LEVEL_READ_ONLY)

        response = member.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags', {
            'asset_ids': [writable_asset_id, read_only_asset_id, hidden_asset_id], 'flag_ids': flag_ids,
        })
        self.assertEqual(200, response.status_code)
        statuses = {row['asset_id']: row['status'] for row in response.json()['results']}
        self.assertEqual({writable_asset_id: 'updated', read_only_asset_id: 'denied', hidden_asset_id: 'denied'},
                         statuses)
        self.assertNotIn('srv-hidden', response.text)
        for case_id, asset_id, expected in ((writable_case_id, writable_asset_id, len(flag_ids)),
                                            (read_only_case_id, read_only_asset_id, 0),
                                            (hidden_case_id, hidden_asset_id, 0)):
            asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
            self.assertEqual(expected, len(asset['flags']))

    def test_bulk_flag_should_reject_flag_id_with_flag_ids(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-flag')
        flag_id = self._flag_id()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags',
                                        {'asset_ids': [asset_id], 'flag_id': flag_id, 'flag_ids': [flag_id]})
        self.assertEqual(400, response.status_code)

    def test_bulk_flag_should_reject_an_unknown_action(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-flag')
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags',
                                        {'asset_ids': [asset_id], 'flag_id': self._flag_id(), 'action': 'toggle'})
        self.assertEqual(400, response.status_code)

    def test_bulk_status_should_update_the_assets(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-status')
        path = f'/api/v2/war-rooms/{room_id}/scope/assets/status'

        response = self._subject.create(path, {'asset_ids': [asset_id], 'asset_compromise_status_id': 1,
                                               'analysis_status_id': 2})
        self.assertEqual(200, response.status_code)
        self.assertEqual(['updated'], [row['status'] for row in response.json()['results']])
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertEqual((1, 2), (asset['asset_compromise_status_id'], asset['analysis_status_id']))

        response = self._subject.create(path, {'asset_ids': [asset_id], 'asset_compromise_status_id': 1})
        self.assertEqual(['unchanged'], [row['status'] for row in response.json()['results']])

    def test_bulk_status_should_reject_an_empty_change(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-status')
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/status',
                                        {'asset_ids': [asset_id]})
        self.assertEqual(400, response.status_code)

    def test_bulk_status_should_deny_a_member_without_case_access(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'secret-host')
        member = self._member(room_id)
        response = member.create(f'/api/v2/war-rooms/{room_id}/scope/assets/status',
                                 {'asset_ids': [asset_id], 'asset_compromise_status_id': 1})
        self.assertEqual(200, response.status_code)
        row = response.json()['results'][0]
        self.assertEqual(('denied', None), (row['status'], row['case_id']))
        self.assertNotIn('secret-host', response.text)
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertNotEqual(1, asset['asset_compromise_status_id'])

    def test_bulk_status_should_deny_a_member_with_read_only_case_access(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-read-only')
        member = self._member(room_id)
        self._subject.grant_case_access(member, case_id, IRIS_CASE_ACCESS_LEVEL_READ_ONLY)
        response = member.create(f'/api/v2/war-rooms/{room_id}/scope/assets/status',
                                 {'asset_ids': [asset_id], 'asset_compromise_status_id': 1})
        self.assertEqual(200, response.status_code)
        row = response.json()['results'][0]
        self.assertEqual(('denied', case_id), (row['status'], row['case_id']))
        asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
        self.assertNotEqual(1, asset['asset_compromise_status_id'])

    def test_bulk_status_should_only_update_the_cases_the_member_can_write(self):
        room_id = self._room()
        writable_case_id = self._attach_case(room_id)
        hidden_case_id = self._attach_case(room_id)
        writable_asset_id = self._asset(writable_case_id, 'srv-writable')
        hidden_asset_id = self._asset(hidden_case_id, 'srv-hidden')
        outside_case_id = self._subject.create_dummy_case()
        outside_asset_id = self._asset(outside_case_id, 'srv-outside')
        member = self._member(room_id)
        self._subject.grant_case_access(member, writable_case_id)
        # Full access on a case the room does not include is not enough either.
        self._subject.grant_case_access(member, outside_case_id)
        response = member.create(f'/api/v2/war-rooms/{room_id}/scope/assets/status', {
            'asset_ids': [writable_asset_id, hidden_asset_id, outside_asset_id],
            'asset_compromise_status_id': 1,
        })
        statuses = {row['asset_id']: row['status'] for row in response.json()['results']}
        self.assertEqual({writable_asset_id: 'updated', hidden_asset_id: 'denied', outside_asset_id: 'denied'},
                         statuses)
        for case_id, asset_id, expected in ((writable_case_id, writable_asset_id, True),
                                            (hidden_case_id, hidden_asset_id, False),
                                            (outside_case_id, outside_asset_id, False)):
            asset = self._subject.get(f'/api/v2/cases/{case_id}/assets/{asset_id}').json()
            self.assertEqual(expected, asset['asset_compromise_status_id'] == 1)

    def test_bulk_status_should_be_forbidden_without_war_room_write(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        asset_id = self._asset(case_id, 'srv-status')
        # Room member with full case access, but only the war rooms read permission.
        user = self._subject.create_dummy_user(permissions=0x8000)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/members', {'user_id': user.get_identifier()})
        self._subject.grant_case_access(user, case_id)
        response = user.create(f'/api/v2/war-rooms/{room_id}/scope/assets/status',
                               {'asset_ids': [asset_id], 'asset_compromise_status_id': 1})
        self.assertEqual(403, response.status_code)

    def test_list_assets_should_carry_and_filter_the_flags(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        flagged_id = self._asset(case_id, 'srv-flagged')
        other_id = self._asset(case_id, 'srv-other')
        flag_id = self._flag_id()
        self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/assets/flags',
                             {'asset_ids': [flagged_id], 'flag_id': flag_id})
        path = f'/api/v2/war-rooms/{room_id}/scope/assets'

        assets = {asset['asset_id']: asset for asset in self._subject.get(path).json()['data']}
        self.assertEqual([flag_id], [entry['flag_id'] for entry in assets[flagged_id]['flags']])
        self.assertEqual([], assets[other_id]['flags'])

        with_flag = self._subject.get(path, {'flag_id': flag_id}).json()['data']
        self.assertEqual([flagged_id], [asset['asset_id'] for asset in with_flag])
        unflagged = self._subject.get(path, {'flag_id': 'none'}).json()['data']
        self.assertEqual([other_id], [asset['asset_id'] for asset in unflagged])
        without = self._subject.get(path, {'without_flag_id': flag_id}).json()['data']
        self.assertEqual([other_id], [asset['asset_id'] for asset in without])

    def test_export_iocs_should_return_attachment(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        self._ioc(case_id, '3.3.3.3')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs/export', {'format': 'csv'})
        self.assertEqual(200, response.status_code)
        self.assertIn('attachment', response.headers['Content-Disposition'])
        self.assertIn('3.3.3.3', response.text)
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs/export', {'format': 'xml'})
        self.assertEqual(400, response.status_code)

    # -- IOCs held by the war room itself, without any case ------------------

    def _room_ioc(self, room_id, value, **fields):
        return self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/room-iocs',
                                    {'ioc': {'ioc_value': value, 'ioc_type_id': 1, 'ioc_tlp_id': 2, **fields}})

    def test_room_ioc_should_be_listed_without_any_case_nor_staging(self):
        room_id = self._room()
        response = self._room_ioc(room_id, 'room-only.example', ioc_tags=['phishing'])
        self.assertEqual(201, response.status_code)
        room_ioc = response.json()['room_ioc']
        self.assertEqual('created', response.json()['status'])
        self.assertEqual(('room-only.example', 'phishing'), (room_ioc['ioc_value'], room_ioc['ioc_tags']))

        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs', {'page': 1}).json()
        self.assertEqual([], body['data'])
        self.assertEqual([room_ioc['room_ioc_id']], [ioc['room_ioc_id'] for ioc in body['room_iocs']])
        self.assertEqual((1, 1), (body['total'], body['room_total']))
        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs').json()
        self.assertEqual(['room-only.example'], [ioc['ioc_value'] for ioc in body['room_iocs']])
        self.assertEqual([], self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/staging').json())

    def test_room_ioc_should_be_held_once_per_indicator(self):
        room_id = self._room()
        room_ioc_id = self._room_ioc(room_id, 'Twice.example').json()['room_ioc']['room_ioc_id']
        response = self._room_ioc(room_id, ' twice.EXAMPLE ')
        self.assertEqual(200, response.status_code)
        self.assertEqual(('exists', room_ioc_id),
                         (response.json()['status'], response.json()['room_ioc']['room_ioc_id']))

    def test_room_ioc_should_share_the_indicator_of_the_case_iocs(self):
        room_id = self._room()
        case_id = self._attach_case(room_id)
        self._ioc(case_id, 'shared.example')
        self._room_ioc(room_id, 'Shared.example')
        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs', {'page': 1}).json()
        self.assertEqual(1, body['total'])
        self.assertEqual(body['data'][0]['group_key'], body['room_iocs'][0]['group_key'])

    def test_room_ioc_should_be_edited_then_deleted(self):
        room_id = self._room()
        room_ioc_id = self._room_ioc(room_id, 'edit-me.example').json()['room_ioc']['room_ioc_id']
        path = f'/api/v2/war-rooms/{room_id}/scope/room-iocs/{room_ioc_id}'
        response = self._subject.patch(path, {'ioc': {'ioc_value': 'edited.example', 'ioc_description': 'C2'}})
        self.assertEqual(200, response.status_code)
        self.assertEqual(('edited.example', 'C2', 2),
                         (response.json()['ioc_value'], response.json()['ioc_description'],
                          response.json()['ioc_tlp_id']))
        response = self._subject.patch(path, {'ioc': {'ioc_type_id': 999999}})
        self.assertEqual(400, response.status_code)

        self.assertEqual(204, self._subject.delete(path).status_code)
        self.assertEqual(404, self._subject.delete(path).status_code)
        self.assertEqual(404, self._subject.patch(path, {'ioc': {'ioc_description': 'x'}}).status_code)

    def test_room_ioc_edit_should_refuse_the_value_of_another_room_ioc(self):
        room_id = self._room()
        self._room_ioc(room_id, 'first.example')
        room_ioc_id = self._room_ioc(room_id, 'second.example').json()['room_ioc']['room_ioc_id']
        response = self._subject.patch(f'/api/v2/war-rooms/{room_id}/scope/room-iocs/{room_ioc_id}',
                                       {'ioc': {'ioc_value': 'FIRST.example'}})
        self.assertEqual(400, response.status_code)

    def test_room_ioc_should_not_be_reachable_from_another_room(self):
        room_id = self._room()
        other_room_id = self._room('Other Room')
        room_ioc_id = self._room_ioc(room_id, 'mine.example').json()['room_ioc']['room_ioc_id']
        path = f'/api/v2/war-rooms/{other_room_id}/scope/room-iocs/{room_ioc_id}'
        self.assertEqual(404, self._subject.patch(path, {'ioc': {'ioc_description': 'x'}}).status_code)
        self.assertEqual(404, self._subject.delete(path).status_code)
        body = self._subject.get(f'/api/v2/war-rooms/{other_room_id}/scope/iocs').json()
        self.assertEqual([], body['room_iocs'])

    def test_room_ioc_push_should_copy_to_the_case_and_keep_the_room_copy(self):
        room_id = self._room()
        room_ioc_id = self._room_ioc(room_id, 'pushed.example').json()['room_ioc']['room_ioc_id']
        case_id = self._attach_case(room_id)
        body = {'room_ioc_ids': [room_ioc_id], 'case_ids': [case_id]}
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/room-iocs/push', body)
        self.assertEqual(200, response.status_code)
        row = response.json()['results'][0]
        self.assertEqual(('created', room_ioc_id), (row['status'], row['room_ioc_id']))
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/room-iocs/push', body)
        self.assertEqual(('exists', row['new_ioc_id']), (response.json()['results'][0]['status'],
                                                          response.json()['results'][0]['existing_ioc_id']))
        body = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs').json()
        self.assertEqual(['pushed.example'], [ioc['ioc_value'] for ioc in body['data']])
        self.assertEqual(['pushed.example'], [ioc['ioc_value'] for ioc in body['room_iocs']])

    def test_room_ioc_should_be_exported(self):
        room_id = self._room()
        self._room_ioc(room_id, 'exported.example')
        response = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/iocs/export', {'format': 'csv'})
        self.assertEqual(200, response.status_code)
        self.assertIn('exported.example', response.text)
        self.assertIn('war room', response.text)

    def test_room_ioc_should_need_war_room_access(self):
        room_id = self._room()
        user = self._subject.create_dummy_user()
        response = user.create(f'/api/v2/war-rooms/{room_id}/scope/room-iocs',
                               {'ioc': {'ioc_value': 'x.example', 'ioc_type_id': 1}})
        self.assertEqual(403, response.status_code)

    # -- registry assets created from the war room for a customer -------------

    def _registry_writer(self, room_id, customers):
        member = self._subject.create_dummy_user(permissions=_WAR_ROOMS_READ_WRITE
                                                 | IRIS_PERMISSION_ASSET_MANAGER_READ
                                                 | IRIS_PERMISSION_ASSET_MANAGER_WRITE)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/members', {'user_id': member.get_identifier()})
        self._subject.create(f'/manage/users/{member.get_identifier()}/customers/update',
                             {'customers_membership': list(customers)})
        return member

    def _create_registry_asset(self, actor, room_id, customer_id, name):
        return actor.create(f'/api/v2/war-rooms/{room_id}/scope/registry-assets/create',
                            {'customer_id': customer_id, 'asset': {'asset_name': name, 'asset_type_id': 1}})

    def test_registry_asset_created_without_case_should_show_its_customer(self):
        room_id = self._room()
        customer_id = self._subject.create_dummy_customer()
        response = self._create_registry_asset(self._subject, room_id, customer_id, 'fw-room-01')
        self.assertEqual(201, response.status_code)
        self.assertEqual(('created', 'created'), (response.json()['asset'], response.json()['attachment']))

        attached = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/registry-assets').json()['data']
        self.assertEqual([('fw-room-01', customer_id, None)],
                         [(row['asset_name'], row['customer_id'], row['case_id']) for row in attached])
        self.assertIsNotNone(attached[0]['customer_name'])

        customers = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/customers').json()['data']
        entry = next(entry for entry in customers if entry['customer_id'] == customer_id)
        self.assertEqual(([], 1), (entry['cases'], entry['registry_assets']))

    def test_registry_asset_create_should_reuse_the_asset_of_the_customer(self):
        room_id = self._room()
        customer_id = self._subject.create_dummy_customer()
        first = self._create_registry_asset(self._subject, room_id, customer_id, 'fw-room-02').json()
        response = self._create_registry_asset(self._subject, room_id, customer_id, 'FW-room-02')
        self.assertEqual(200, response.status_code)
        self.assertEqual(('existing', 'existing', first['managed_asset_id']),
                         (response.json()['asset'], response.json()['attachment'],
                          response.json()['managed_asset_id']))

    def test_attached_registry_asset_should_count_for_its_customer(self):
        room_id = self._room()
        customer_id = self._subject.create_dummy_customer()
        case_id = self._subject.create_dummy_case(customer_id)
        self._subject.create(f'/api/v2/war-rooms/{room_id}/cases', {'case_id': case_id})
        managed_asset_id = self._subject.create('/api/v2/manage/managed-assets', {
            'name': 'registry-host', 'asset_type_id': 1, 'client_id': customer_id}).json()['managed_asset_id']
        self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/registry-assets',
                             {'managed_asset_ids': [managed_asset_id]})
        customers = self._subject.get(f'/api/v2/war-rooms/{room_id}/scope/customers').json()['data']
        entry = next(entry for entry in customers if entry['customer_id'] == customer_id)
        self.assertEqual(([case_id], 1), ([case['case_id'] for case in entry['cases']], entry['registry_assets']))

    def test_registry_asset_create_should_be_refused_outside_the_customers_of_the_user(self):
        room_id = self._room()
        customer_id = self._subject.create_dummy_customer()
        other_customer_id = self._subject.create_dummy_customer()
        member = self._registry_writer(room_id, [customer_id])
        response = self._create_registry_asset(member, room_id, other_customer_id, 'fw-room-03')
        self.assertEqual(403, response.status_code)
        response = self._create_registry_asset(member, room_id, customer_id, 'fw-room-03')
        self.assertEqual(201, response.status_code)

    def test_registry_asset_create_should_validate_the_payload(self):
        room_id = self._room()
        customer_id = self._subject.create_dummy_customer()
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/registry-assets/create',
                                        {'customer_id': str(customer_id), 'asset': {'asset_name': 'x'}})
        self.assertEqual(400, response.status_code)
        response = self._subject.create(f'/api/v2/war-rooms/{room_id}/scope/registry-assets/create',
                                        {'customer_id': customer_id, 'asset': {'asset_name': 'x'}})
        self.assertEqual(400, response.status_code)
