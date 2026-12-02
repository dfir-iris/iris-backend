#  IRIS Source Code
#  Copyright (C) 2023 - DFIR-IRIS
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

import time
from unittest import TestCase
from iris import Iris
from iris import IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
from iris import IRIS_CASE_ACCESS_LEVEL_READ_ONLY
from iris import IRIS_INITIAL_CUSTOMER_IDENTIFIER
from iris import IRIS_PERMISSION_CASE_ACCESS_MANAGE

_ALERT_STATUS_ASSIGNED = 3
_ALERT_STATUS_CLOSED = 6
_ALERT_RESOLUTION_FALSE_POSITIVE = 1
_ALERT_RESOLUTION_TRUE_POSITIVE_WITH_IMPACT = 2
_CASE_OUTCOME_TRUE_POSITIVE_WITH_IMPACT = 2
_WEBHOOKS = '/api/v2/manage/webhooks'


def _get_case_with_identifier(response, identifier):
    for case in response['data']:
        if identifier == case['case_id']:
            return case
    raise ValueError('Case not found')


class TestsRestCases(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def test_manage_case_filter_api_rest_should_fail(self):
        self._subject.create_dummy_case()
        response = self._subject.get('/manage/cases/filter').json()
        self.assertEqual('success', response['status'])

    def test_create_case_should_return_201(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        })
        self.assertEqual(201, response.status_code)

    def test_create_case_with_spurious_slash_should_return_404(self):
        response = self._subject.create('/api/v2/cases/', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        })
        self.assertEqual(404, response.status_code)

    def test_create_case_with_missing_name_should_return_400(self):
        response = self._subject.create('/api/v2/cases', {
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        })
        self.assertEqual(400, response.status_code)

    def test_create_case_with_classification_id_should_set_classification_id(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': '',
            'classification_id': 2
        }).json()
        self.assertEqual(2, response['classification_id'])

    def test_create_case_should_add_a_new_case(self):
        response = self._subject.get('/api/v2/cases').json()
        initial_case_count = len(response['data'])
        self._subject.create_dummy_case()
        response = self._subject.get('/api/v2/cases').json()
        case_count = len(response['data'])
        self.assertEqual(initial_case_count + 1, case_count)

    def test_get_case_should_return_case_data(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        }).json()
        identifier = response['case_id']
        response = self._subject.get(f'/api/v2/cases/{identifier}').json()
        self.assertEqual('description', response['case_description'])

    def test_delete_case_should_return_204(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        }).json()
        identifier = response['case_id']
        response = self._subject.delete(f'/api/v2/cases/{identifier}')
        self.assertEqual(204, response.status_code)

    def test_get_case_should_return_404_after_it_is_deleted(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        }).json()
        identifier = response['case_id']
        self._subject.delete(f'/api/v2/cases/{identifier}')
        response = self._subject.get(f'/api/v2/cases/{identifier}')
        self.assertEqual(404, response.status_code)

    def test_update_case_should_not_require_case_name_issue_358(self):
        case_identifier = self._subject.create_dummy_case()
        response = self._subject.create(f'/manage/cases/update/{case_identifier}', {'case_tags': 'test,example'}).json()
        self.assertEqual('success', response['status'])

    def test_get_cases_should_not_fail(self):
        response = self._subject.get('/api/v2/cases')
        self.assertEqual(200, response.status_code)

    def test_get_cases_should_filter_on_case_name(self):
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'test_get_cases_should_filter_on_case_name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        }).json()
        case_identifier = response['case_id']
        filters = {'case_name': 'test_get_cases_should_filter_on_case_name'}
        response = self._subject.get('/api/v2/cases', query_parameters=filters).json()
        identifiers = []
        for case in response['data']:
            identifiers.append(case['case_id'])
        self.assertIn(case_identifier, identifiers)

    def test_get_cases_should_filter_on_is_open(self):
        case_identifier = self._subject.create_dummy_case()
        self._subject.create(f'/manage/cases/close/{case_identifier}', {})
        filters = {'is_open': 'true'}
        response = self._subject.get('/api/v2/cases', query_parameters=filters).json()
        identifiers = []
        for case in response['data']:
            identifiers.append(case['case_id'])
        self.assertNotIn(case_identifier, identifiers)

    def test_get_cases_should_return_the_state_name(self):
        case_identifier = self._subject.create_dummy_case()
        response = self._subject.get('/api/v2/cases').json()
        case = _get_case_with_identifier(response, case_identifier)
        self.assertEqual('Open', case['state']['state_name'])

    def test_get_cases_should_return_the_owner_name(self):
        case_identifier = self._subject.create_dummy_case()
        response = self._subject.get('/api/v2/cases').json()
        case = _get_case_with_identifier(response, case_identifier)
        self.assertEqual('administrator', case['owner']['user_name'])

    def test_get_case_should_have_field_case_name(self):
        case_identifier = self._subject.create_dummy_case()
        response = self._subject.get(f'/api/v2/cases/{case_identifier}').json()
        self.assertIn('case_name', response)

    def test_get_case_should_have_field_case_customer_id(self):
        case_identifier = self._subject.create_dummy_case()
        response = self._subject.get(f'/api/v2/cases/{case_identifier}').json()
        self.assertIn('case_customer_id', response)

    def test_create_case_should_return_data_with_case_customer_when_case_customer_is_an_empty_string(self):
        body = {
            'case_name': 'case name',
            'case_description': 'description',
            'case_customer_id': '',
            'case_soc_id': ''
        }
        response = self._subject.create('/api/v2/cases', body).json()
        self.assertIn('case_customer_id', response['data'])

    def test_create_case_should_return_field_case_customer(self):
        body = {
            'case_name': 'case name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': ''
        }
        response = self._subject.create('/api/v2/cases', body).json()
        self.assertEqual(1, response['case_customer']['customer_id'])

    def test_update_case_should_return_200(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'case_name': 'new name'})
        self.assertEqual(200, response.status_code)

    def test_update_case_should_allow_to_update_severity(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'severity_id': 5}).json()
        self.assertEqual(5, response['severity_id'])

    def test_update_case_should_allow_to_update_classification(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'classification_id': 3}).json()
        self.assertEqual(3, response['classification_id'])

    def test_update_case_should_allow_to_update_owner(self):
        user = self._subject.create_dummy_user()
        identifier = self._subject.create_dummy_case()
        # An owner must be able to open the case they are handed — see
        # test_update_case_should_reject_owner_without_case_access below.
        self._subject.grant_case_access(user, identifier)
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'owner_id': user.get_identifier()}).json()
        self.assertEqual(user.get_identifier(), response['owner']['id'])

    def test_update_case_should_allow_to_update_state(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'state_id': 2}).json()
        self.assertEqual(2, response['state']['state_id'])

    def test_update_case_should_allow_to_update_status(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'status_id': 2}).json()
        self.assertEqual(2, response['status_id'])

    def test_update_case_should_allow_to_update_customer(self):
        identifier = self._subject.create_dummy_case()
        customer_identifier = self._subject.create_dummy_customer()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'case_customer_id': customer_identifier}).json()
        self.assertEqual(customer_identifier, response['case_customer_id'])

    def test_update_case_should_allow_to_update_reviewer(self):
        identifier = self._subject.create_dummy_case()
        user = self._subject.create_dummy_user()
        # Same gate as the owner above.
        self._subject.grant_case_access(user, identifier)
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'reviewer_id': user.get_identifier()}).json()
        self.assertEqual(user.get_identifier(), response['reviewer_id'])

    def test_update_case_should_allow_to_update_tags(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'case_tags': 'tag1,tag2'}).json()
        self.assertEqual('tag1,tag2', response['case_tags'])

    def test_update_case_should_return_invalid_integer_on_case_severity_update(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'severity_id': 'invalid_integer'})
        self.assertEqual(400, response.status_code)
        self.assertEqual(['Not a valid integer.'], response.json()['data']['severity_id'])

    def test_close_case_should_set_closing_date(self):
        identifier = self._subject.create_dummy_case()
        response = self._subject.create(f'/manage/cases/close/{identifier}', {}).json()
        self.assertIsNotNone(response['data']['close_date'])

    def _create_case_with_alerts(self):
        """A case escalated from an alert, with a second alert merged in, and a true positive outcome."""
        alert_identifiers = []
        for title in ('escalated', 'merged'):
            body = {'alert_title': title, 'alert_severity_id': 4, 'alert_status_id': _ALERT_STATUS_ASSIGNED,
                    'alert_customer_id': IRIS_INITIAL_CUSTOMER_IDENTIFIER}
            alert_identifiers.append(self._subject.create('/api/v2/alerts', body).json()['alert_id'])
        case_identifier = self._subject.create(f'/api/v2/alerts/escalate/{alert_identifiers[0]}',
                                               {'case_title': 'escalated'}).json()['case_id']
        self._subject.create(f'/api/v2/alerts/merge/{alert_identifiers[1]}', {'target_case_id': case_identifier})
        self._subject.update(f'/api/v2/cases/{case_identifier}', {'status_id': _CASE_OUTCOME_TRUE_POSITIVE_WITH_IMPACT})
        return case_identifier, alert_identifiers

    def _get_closed_state_identifier(self):
        states = self._subject.get('/api/v2/manage/case-objects/case-states').json()['data']
        return next(state['state_id'] for state in states if state['state_name'] == 'Closed')

    def _close_case_with_state(self, case_identifier):
        self._subject.update(f'/api/v2/cases/{case_identifier}', {'state_id': self._get_closed_state_identifier()})

    def _get_history_actions(self, url):
        history = self._subject.get(url).json()['modification_history']
        return [history[timestamp]['action'] for timestamp in sorted(history, key=float)]

    def test_close_case_should_close_its_alerts_with_the_resolution_of_the_case_outcome(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        self._subject.create(f'/api/v2/cases/{case_identifier}/close', {})
        for alert_identifier in alert_identifiers:
            alert = self._subject.get(f'/api/v2/alerts/{alert_identifier}').json()
            self.assertEqual(_ALERT_STATUS_CLOSED, alert['alert_status_id'])
            self.assertEqual(_ALERT_RESOLUTION_TRUE_POSITIVE_WITH_IMPACT, alert['alert_resolution_status_id'])
            self.assertIsNotNone(alert['resolved_at'])

    def test_close_case_should_keep_the_resolution_set_on_an_alert(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        self._subject.update(f'/api/v2/alerts/{alert_identifiers[1]}',
                             {'alert_resolution_status_id': _ALERT_RESOLUTION_FALSE_POSITIVE})
        self._subject.create(f'/api/v2/cases/{case_identifier}/close', {})
        alert = self._subject.get(f'/api/v2/alerts/{alert_identifiers[1]}').json()
        self.assertEqual(_ALERT_STATUS_CLOSED, alert['alert_status_id'])
        self.assertEqual(_ALERT_RESOLUTION_FALSE_POSITIVE, alert['alert_resolution_status_id'])

    def test_close_case_should_add_a_history_entry_to_its_alerts(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        self._subject.create(f'/api/v2/cases/{case_identifier}/close', {})
        response = self._subject.get(f'/api/v2/alerts/{alert_identifiers[0]}').json()
        modification = self._subject.get_most_recent_object_history_entry(response)
        self.assertEqual(f'Alert closed with case #{case_identifier}, resolution set from the case outcome',
                         modification['action'])

    def test_close_case_should_add_a_history_entry(self):
        case_identifier = self._subject.create_dummy_case()
        self._subject.create(f'/api/v2/cases/{case_identifier}/close', {})
        self.assertIn('case closed', self._get_history_actions(f'/api/v2/cases/{case_identifier}'))

    def test_legacy_close_case_should_keep_the_resolution_set_on_an_alert(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        self._subject.update(f'/api/v2/alerts/{alert_identifiers[1]}',
                             {'alert_resolution_status_id': _ALERT_RESOLUTION_FALSE_POSITIVE})
        self._subject.create(f'/manage/cases/close/{case_identifier}', {})
        resolutions = [self._subject.get(f'/api/v2/alerts/{identifier}').json()['alert_resolution_status_id']
                       for identifier in alert_identifiers]
        self.assertEqual([_ALERT_RESOLUTION_TRUE_POSITIVE_WITH_IMPACT, _ALERT_RESOLUTION_FALSE_POSITIVE], resolutions)

    def test_update_case_state_to_closed_should_close_its_alerts_with_the_resolution_of_the_case_outcome(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        self._close_case_with_state(case_identifier)
        alert = self._subject.get(f'/api/v2/alerts/{alert_identifiers[0]}').json()
        self.assertEqual(_ALERT_STATUS_CLOSED, alert['alert_status_id'])
        self.assertEqual(_ALERT_RESOLUTION_TRUE_POSITIVE_WITH_IMPACT, alert['alert_resolution_status_id'])

    def test_update_case_state_to_closed_should_add_a_history_entry(self):
        case_identifier = self._subject.create_dummy_case()
        self._close_case_with_state(case_identifier)
        self.assertIn('case closed', self._get_history_actions(f'/api/v2/cases/{case_identifier}'))

    def _get_event_data(self, webhook_identifier, expected_count):
        deliveries = []
        for _ in range(40):
            deliveries = self._subject.get(f'{_WEBHOOKS}/{webhook_identifier}/deliveries').json()['data']
            if len(deliveries) >= expected_count:
                break
            time.sleep(0.5)
        events = []
        for delivery in sorted(deliveries, key=lambda d: d['id']):
            payload = self._subject.get(f'{_WEBHOOKS}/deliveries/{delivery["id"]}').json()['payload']
            events.append((delivery['event'], payload['data']))
        return events

    def test_close_case_should_send_the_alert_and_case_events_once_the_change_is_stored(self):
        case_identifier, alert_identifiers = self._create_case_with_alerts()
        webhook = self._subject.create(_WEBHOOKS, {
            'name': 'Receiver', 'enabled': True, 'url': 'https://hooks.example.org/in', 'verify_tls': False,
            'events': ['on_postload_alert_update', 'on_postload_alert_resolution_update', 'on_postload_case_update'],
        }).json()
        self._subject.create(f'/api/v2/cases/{case_identifier}/close', {})
        # One update and one resolution event per alert, then the case update
        events = self._get_event_data(webhook['id'], 5)
        alert_events = [(event, data['alert_id'], data['alert_resolution_status_id'],
                         data['resolution_status']['resolution_status_id'])
                        for event, data in events if event != 'on_postload_case_update']
        resolution = _ALERT_RESOLUTION_TRUE_POSITIVE_WITH_IMPACT
        self.assertEqual(sorted((event, identifier, resolution, resolution) for identifier in alert_identifiers
                                for event in ('on_postload_alert_update', 'on_postload_alert_resolution_update')),
                         sorted(alert_events))
        case_events = [data for event, data in events if event == 'on_postload_case_update']
        self.assertEqual(1, len(case_events))
        self.assertIn('case closed', [entry['action'] for entry in case_events[0]['modification_history'].values()])

    def test_create_case_with_integer_template_id_should_not_crash(self):
        # Regression: cases_create called len() on case_template_id, which crashes
        # when the value is an integer (valid API usage) instead of a string.
        response = self._subject.create('/api/v2/cases', {
            'case_name': 'name',
            'case_description': 'description',
            'case_customer_id': 1,
            'case_soc_id': '',
            'case_template_id': 1,
        })
        # 400 is acceptable (template not found), but not 500
        self.assertIn(response.status_code, [201, 400])

    def test_update_deleted_case_should_return_404_not_integrity_error(self):
        # Regression: admin bypassed the case-existence check in check_ua_case_client,
        # causing a FK violation when attempting to cache effective access for a deleted case.
        identifier = self._subject.create_dummy_case()
        self._subject.delete(f'/api/v2/cases/{identifier}')
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'case_name': 'new name'})
        self.assertEqual(404, response.status_code)

    # ---------------------------------------------------------------------
    # The four cases below have NEVER BEEN EXECUTED. They were written
    # without a docker host, so nothing here has met a running stack. The
    # executed evidence for the same two behaviours is the local suite:
    #   source/tests/app/blueprints/rest/v2/test_cases_assignment_gate.py
    #   source/tests/app/schema/test_case_schema_mass_assignment.py
    # Treat a failure here as "the REST layer disagrees with the unit
    # layer", and read it before assuming it is a regression.
    #
    # One known limit: the gate behind the first three is
    # ac_fast_check_user_has_case_access, whose check_ua_case_client
    # fallback reads the *caller's* session permissions, not the
    # assignee's. That short-circuit only fires on session-cookie auth,
    # and this suite authenticates with an API key, so these cases prove
    # the API-key path only.
    # ---------------------------------------------------------------------

    def test_update_case_should_reject_owner_without_case_access(self):
        identifier = self._subject.create_dummy_case()
        user = self._subject.create_dummy_user()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'owner_id': user.get_identifier()})
        self.assertEqual(400, response.status_code)

    def test_update_case_should_reject_reviewer_without_case_access(self):
        identifier = self._subject.create_dummy_case()
        user = self._subject.create_dummy_user()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'reviewer_id': user.get_identifier()})
        self.assertEqual(400, response.status_code)

    def test_update_case_should_allow_owner_with_case_access(self):
        identifier = self._subject.create_dummy_case()
        user = self._subject.create_dummy_user()
        self._subject.grant_case_access(user, identifier)
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'owner_id': user.get_identifier()})
        self.assertEqual(200, response.status_code)
        self.assertEqual(user.get_identifier(), response.json()['owner']['id'])

    def test_create_case_with_foreign_case_id_should_not_adopt_that_case(self):
        # CaseSchemaForAPIV2 is load_instance=True: while case_id was a
        # loadable field, a create carrying someone else's case_id made
        # marshmallow-sqlalchemy fetch that row and overwrite it.
        victim_identifier = self._subject.create_dummy_case()
        victim = self._subject.get(f'/api/v2/cases/{victim_identifier}').json()
        response = self._subject.create('/api/v2/cases', {
            'case_id': victim_identifier,
            'case_name': 'pwned',
            'case_description': 'attacker controlled',
            'case_customer_id': 1,
            'case_soc_id': ''
        })
        # case_id is dump_only and the schema excludes unknown input, so the
        # create succeeds — it just ignores the supplied id.
        self.assertEqual(201, response.status_code)
        self.assertNotEqual(victim_identifier, response.json()['case_id'])

        unchanged = self._subject.get(f'/api/v2/cases/{victim_identifier}').json()
        self.assertEqual(victim['case_name'], unchanged['case_name'])
        self.assertEqual(victim['case_description'], unchanged['case_description'])

    def _set_case_custom_attributes_schema(self, content):
        rows = self._subject.get('/api/v2/manage/custom-attributes', query_parameters={'attribute_for': 'case'}).json()
        row = rows[0]
        self.addCleanup(self._subject.update, f'/api/v2/manage/custom-attributes/{row["attribute_id"]}',
                        {'attribute_content': row['attribute_content']})
        response = self._subject.update(f'/api/v2/manage/custom-attributes/{row["attribute_id"]}',
                                        {'attribute_content': content})
        self.assertEqual(200, response.status_code)

    def test_update_case_custom_attributes_should_succeed_when_the_case_has_none_issue_1154(self):
        self._set_case_custom_attributes_schema({'SLA': {'Status': {'type': 'input_string', 'mandatory': False, 'value': ''}}})
        identifier = self._subject.create_dummy_case()
        response = self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'SLA': {'Status': 'x'}}})
        self.assertEqual(200, response.status_code)
        attributes = self._subject.get(f'/api/v2/cases/{identifier}').json()['custom_attributes']
        self.assertEqual({'type': 'input_string', 'mandatory': False, 'value': 'x'}, attributes['SLA']['Status'])

    def test_update_case_custom_attributes_should_keep_tabs_not_sent_issue_1154(self):
        self._set_case_custom_attributes_schema({
            'A': {'f': {'type': 'input_string', 'mandatory': False, 'value': ''}},
            'B': {'g': {'type': 'input_string', 'mandatory': False, 'value': ''}},
        })
        identifier = self._subject.create_dummy_case()
        self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'A': {'f': '1'}, 'B': {'g': '2'}}})
        self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'A': {'f': '3'}}})
        attributes = self._subject.get(f'/api/v2/cases/{identifier}').json()['custom_attributes']
        self.assertEqual('3', attributes['A']['f']['value'])
        self.assertEqual('2', attributes['B']['g']['value'])

    def test_update_case_custom_attributes_should_not_let_the_client_write_html_issue_1154(self):
        self._set_case_custom_attributes_schema({'R': {'h': {'type': 'html', 'mandatory': False, 'value': '<b>schema</b>'}}})
        identifier = self._subject.create_dummy_case()
        self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'R': {'h': '<script>alert(1)</script>'}}})
        attributes = self._subject.get(f'/api/v2/cases/{identifier}').json()['custom_attributes']
        self.assertEqual('<b>schema</b>', attributes['R']['h']['value'])

    def test_update_case_custom_attributes_should_unwrap_values_sent_in_the_stored_shape_issue_1154(self):
        self._set_case_custom_attributes_schema({'A': {'f': {'type': 'input_string', 'mandatory': False, 'value': ''}}})
        identifier = self._subject.create_dummy_case()
        echoed = {'type': 'input_string', 'mandatory': False, 'value': 'echo'}
        self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'A': {'f': echoed}}})
        self._subject.update(f'/api/v2/cases/{identifier}', {'custom_attributes': {'A': {'f': echoed}}})
        attributes = self._subject.get(f'/api/v2/cases/{identifier}').json()['custom_attributes']
        self.assertEqual(echoed, attributes['A']['f'])

    def _customer_member(self, permissions=None):
        user = self._subject.create_dummy_user(permissions=permissions)
        self._subject.create(
            f'/manage/users/{user.get_identifier()}/customers/update',
            {'customers_membership': [IRIS_INITIAL_CUSTOMER_IDENTIFIER]}
        )
        return user

    def _case_access_manager(self, case_identifier, access_level=IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS):
        user = self._customer_member(permissions=[IRIS_PERMISSION_CASE_ACCESS_MANAGE])
        self._subject.grant_case_access(user, case_identifier, access_level)
        return user

    def test_set_case_access_user_should_return_200_for_case_access_manager_with_full_access(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        grantee = self._customer_member()
        response = manager.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': grantee.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        self.assertEqual(200, response.status_code)

    def test_set_case_access_user_should_let_the_grantee_be_case_owner(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        grantee = self._customer_member()
        manager.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': grantee.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        # Updating a case takes standard_user, which the manager does not hold
        response = self._subject.update(f'/api/v2/cases/{case_identifier}', {'owner_id': grantee.get_identifier()})
        self.assertEqual(200, response.status_code)

    def test_set_case_access_user_should_return_403_without_the_permission(self):
        case_identifier = self._subject.create_dummy_case()
        user = self._customer_member()
        self._subject.grant_case_access(user, case_identifier)
        grantee = self._customer_member()
        response = user.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': grantee.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        self.assertEqual(403, response.status_code)

    def test_set_case_access_user_should_return_403_when_the_manager_has_read_only_access(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier, IRIS_CASE_ACCESS_LEVEL_READ_ONLY)
        grantee = self._customer_member()
        response = manager.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': grantee.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        self.assertEqual(403, response.status_code)

    def test_set_case_access_user_should_return_400_when_changing_own_access(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        response = manager.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': manager.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_READ_ONLY
        })
        self.assertEqual(400, response.status_code)

    def test_set_case_access_user_should_return_400_when_the_grantee_cannot_see_the_customer(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        outsider = self._subject.create_dummy_user()
        response = manager.create(f'/api/v2/cases/{case_identifier}/access/users', {
            'user_id': outsider.get_identifier(),
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        self.assertEqual(400, response.status_code)

    def test_set_case_access_group_should_return_200_for_case_access_manager(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        group_identifier = self._subject.create_dummy_group([])
        response = manager.create(f'/api/v2/cases/{case_identifier}/access/groups', {
            'group_id': group_identifier,
            'access_level': IRIS_CASE_ACCESS_LEVEL_READ_ONLY
        })
        self.assertEqual(200, response.status_code)

    def test_list_case_access_groups_should_return_the_group_access_level(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        group_identifier = self._subject.create_dummy_group([])
        manager.create(f'/api/v2/cases/{case_identifier}/access/groups', {
            'group_id': group_identifier,
            'access_level': IRIS_CASE_ACCESS_LEVEL_READ_ONLY
        })
        groups = manager.get(f'/api/v2/cases/{case_identifier}/access/groups').json()
        group = next(group for group in groups if group['group_id'] == group_identifier)
        self.assertEqual(IRIS_CASE_ACCESS_LEVEL_READ_ONLY, group['access_level'])

    def test_get_case_access_me_should_report_whether_the_user_can_manage_access(self):
        case_identifier = self._subject.create_dummy_case()
        manager = self._case_access_manager(case_identifier)
        user = self._customer_member()
        self._subject.grant_case_access(user, case_identifier)
        managing = manager.get(f'/api/v2/cases/{case_identifier}/access/me').json()
        not_managing = user.get(f'/api/v2/cases/{case_identifier}/access/me').json()
        self.assertTrue(managing['can_manage_access'])
        self.assertFalse(not_managing['can_manage_access'])

    def test_legacy_set_user_case_access_should_return_403_without_the_permission(self):
        case_identifier = self._subject.create_dummy_case()
        user = self._customer_member()
        self._subject.grant_case_access(user, case_identifier)
        grantee = self._customer_member()
        response = user.create(f'/case/access/set-user?cid={case_identifier}', {
            'user_id': grantee.get_identifier(),
            'case_id': case_identifier,
            'access_level': IRIS_CASE_ACCESS_LEVEL_FULL_ACCESS
        })
        self.assertEqual(403, response.status_code)
