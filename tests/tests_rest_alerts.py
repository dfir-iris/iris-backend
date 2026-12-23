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

from concurrent.futures import ThreadPoolExecutor
from unittest import TestCase
from iris import Iris
from iris import ADMINISTRATOR_USER_IDENTIFIER
from iris import IRIS_INITIAL_CUSTOMER_IDENTIFIER
from iris import IRIS_PERMISSION_ALERTS_READ
from iris import IRIS_PERMISSION_ALERTS_WRITE
from iris import IRIS_PERMISSION_ALERTS_DELETE

_IDENTIFIER_FOR_NONEXISTENT_OBJECT = 123456789

_ALERTS_URL = '/api/v2/alerts'
_GROUPED_ALERTS_URL = '/api/v2/alerts/grouped'
_SEARCH_SCHEMA_URL = '/api/v2/alerts/search-schema'

# Seeded by `create_safe_severities` / `create_safe_alert_status`, in this
# order. Severity identifiers run least to most severe, which is what makes
# `severity:>=High` a rank comparison rather than an identifier comparison.
_SEVERITY_MEDIUM = 4
_SEVERITY_HIGH = 5
_SEVERITY_CRITICAL = 6
_STATUS_ASSIGNED = 3
_STATUS_CLOSED = 6
# Seeded by `create_safe_analysis_status`, after 'Unspecified' and 'To be done'.
_ANALYSIS_STATUS_STARTED = 3

# Enough writes in flight for several to share a gevent worker of the
# stack, which is where concurrent requests used to swap alerts (#1173).
_CONCURRENT_WRITERS = 8
_CONCURRENT_ALERTS = 16
_CONCURRENT_ROUNDS = 3


class TestsRestAlerts(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def test_create_alert_should_return_201(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body)
        self.assertEqual(201, response.status_code)

    def test_create_alert_should_return_data_alert_title(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual('title', response['alert_title'])

    def test_create_alert_should_return_data_alert_severity_id(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual(4, response['alert_severity_id'])

    def test_create_alert_should_return_data_alert_status_id(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual(3, response['alert_status_id'])

    def test_create_alert_should_return_data_alert_customer_id(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual(1, response['alert_customer_id'])

    def test_create_alert_should_accept_the_fields_sent_by_the_manual_creation_form(self):
        body = {
            'alert_title': 'Hotline call from the finance team',
            'alert_description': 'User reports a convincing invoice phish.',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_source': 'SOC hotline',
            'alert_source_ref': 'CALL-2026-0042',
            'alert_source_link': 'https://example.org/calls/42',
            'alert_source_event_time': '2026-09-03T14:30:00',
            'alert_note': 'Caller is forwarding the mail.',
            'alert_tags': 'phishing,hotline',
        }
        response = self._subject.create('/api/v2/alerts', body)
        self.assertEqual(201, response.status_code)

    def test_create_alert_should_return_alert_description(self):
        body = {
            'alert_title': 'title',
            'alert_description': 'description',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual('description', response['alert_description'])

    def test_create_alert_should_return_400_when_alert_customer_id_is_missing(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
        }
        response = self._subject.create('/api/v2/alerts', body)
        self.assertEqual(400, response.status_code)

    def test_create_alert_should_return_403_when_user_has_no_permission_to_alert(self):
        user = self._subject.create_dummy_user()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = user.create('/api/v2/alerts', body)
        self.assertEqual(403, response.status_code)

    def test_create_alert_should_return_field_classification_id_null_when_not_provided(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertIsNone(response['alert_classification_id'])

    def test_alerts_with_filter_alerts_assets_should_not_fail(self):
        response = self._subject.get('/api/v2/alerts', query_parameters={'alert_assets': 'some assert name'})
        self.assertEqual(200, response.status_code)

    def test_alerts_filter_with_filter_alert_iocs_should_not_fail(self):
        response = self._subject.get('api/v2/alerts', query_parameters={'alert_iocs': 'some ioc value'})
        self.assertEqual(200, response.status_code)

    def test_alerts_with_empty_value_custom_condition_on_integer_field_should_return_200(self):
        # Regression for GlitchTip #221: a custom_conditions leaf with value=""
        # on a bigint column (e.g. alert_owner_id) caused a DataError:
        # invalid input syntax for type bigint. Empty-value leaves should be skipped.
        import json
        conditions = json.dumps({'logic': 'and', 'conditions': [{'field': 'alert_owner_id', 'operator': 'eq', 'value': ''}]})
        response = self._subject.get('/api/v2/alerts', query_parameters={'custom_conditions': conditions})
        self.assertEqual(200, response.status_code)

    def test_alerts_with_unknown_custom_condition_field_should_return_400_not_500(self):
        # Regression for GlitchTip #222: a typo in the custom_conditions field name
        # (e.g. "alert_stat" instead of "alert_status_id") raised an unhandled
        # ValueError -> 500. Should return 400 instead.
        import json
        conditions = json.dumps({'logic': 'and', 'conditions': [{'field': 'alert_stat', 'operator': 'eq', 'value': ''}]})
        response = self._subject.get('/api/v2/alerts', query_parameters={'custom_conditions': conditions})
        self.assertEqual(400, response.status_code)

    def test_alerts_with_gte_custom_condition_should_return_200(self):
        # Regression: the conditions builder offers '>= greater or equal', but
        # build_condition implemented gte/lte only for JSON paths, so a gte on
        # a real column raised ValueError: Unsupported operator: gte -> 400.
        import json
        conditions = json.dumps({'logic': 'and', 'conditions': [{'field': 'alert_severity_id', 'operator': 'gte', 'value': '1'}]})
        response = self._subject.get('/api/v2/alerts', query_parameters={'custom_conditions': conditions})
        self.assertEqual(200, response.status_code)

    def test_alerts_with_lte_custom_condition_should_return_200(self):
        import json
        conditions = json.dumps({'logic': 'and', 'conditions': [{'field': 'alert_severity_id', 'operator': 'lte', 'value': '5'}]})
        response = self._subject.get('/api/v2/alerts', query_parameters={'custom_conditions': conditions})
        self.assertEqual(200, response.status_code)

    def test_get_alerts_filter_should_show_newly_created_alert_for_administrator(self):
        alert_title = 'title_test'
        body = {
            'alert_title': alert_title,
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        self._subject.create('/alerts/add', body)
        response = self._subject.get('/api/v2/alerts', query_parameters={'alert_title': alert_title}).json()
        self.assertEqual(1, response['total'])

    def test_alert_source_ref_matches_the_full_reference_for_each_listing(self):
        for title, source, reference in (
            ('match', 'monitor', 'INC_42'),
            ('longer reference', 'monitor', 'INC_420'),
            ('similar reference', 'monitor', 'INCX42'),
            ('other source', 'other', 'INC_42'),
        ):
            response = self._subject.create(_ALERTS_URL, {
                'alert_title': title,
                'alert_source': source,
                'alert_source_ref': reference,
                'alert_severity_id': _SEVERITY_MEDIUM,
                'alert_status_id': _STATUS_ASSIGNED,
                'alert_customer_id': IRIS_INITIAL_CUSTOMER_IDENTIFIER,
            })
            self.assertEqual(201, response.status_code)

        parameters = {'alert_source': 'monitor', 'alert_source_ref': 'INC_42'}
        legacy = self._subject.get('/alerts/filter', query_parameters=parameters)
        flat = self._subject.get(_ALERTS_URL, query_parameters=parameters)
        grouped = self._subject.get(_GROUPED_ALERTS_URL, query_parameters=parameters)

        for response in (legacy, flat, grouped):
            self.assertEqual(200, response.status_code)

        self.assertEqual(['match'], [alert['alert_title'] for alert in legacy.json()['data']['alerts']])
        self.assertEqual(['match'], [alert['alert_title'] for alert in flat.json()['data']])
        self.assertEqual(['match'], [unit['alert']['alert_title'] for unit in grouped.json()['data']])

        partial = self._subject.get(_ALERTS_URL, query_parameters={
            'alert_source': 'monitor', 'source_reference': 'INC_42',
        })
        self.assertEqual(200, partial.status_code)
        self.assertCountEqual(['match', 'longer reference', 'similar reference'],
                              [alert['alert_title'] for alert in partial.json()['data']])

    def test_get_alerts_should_return_field_data(self):
        response = self._subject.get('/api/v2/alerts').json()
        self.assertEqual([], response['data'])

    def _create_alert(self, alert_title, alert_severity_id=4):
        body = {
            'alert_title': alert_title,
            'alert_severity_id': alert_severity_id,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        return self._subject.create('/api/v2/alerts', body).json()

    def test_get_alerts_should_order_by_title_ascending(self):
        self._create_alert('charlie')
        self._create_alert('alpha')
        self._create_alert('bravo')
        response = self._subject.get('/api/v2/alerts',
                                     query_parameters={'order_by': 'title', 'sort': 'asc'}).json()
        self.assertEqual(['alpha', 'bravo', 'charlie'],
                         [alert['alert_title'] for alert in response['data']])

    def test_get_alerts_should_order_by_title_descending(self):
        self._create_alert('charlie')
        self._create_alert('alpha')
        self._create_alert('bravo')
        response = self._subject.get('/api/v2/alerts',
                                     query_parameters={'order_by': 'title', 'sort': 'desc'}).json()
        self.assertEqual(['charlie', 'bravo', 'alpha'],
                         [alert['alert_title'] for alert in response['data']])

    def test_get_alerts_should_order_by_severity_descending(self):
        self._create_alert('low', alert_severity_id=2)
        self._create_alert('high', alert_severity_id=5)
        self._create_alert('medium', alert_severity_id=3)
        response = self._subject.get('/api/v2/alerts',
                                     query_parameters={'order_by': 'severity', 'sort': 'desc'}).json()
        self.assertEqual([5, 3, 2], [alert['alert_severity_id'] for alert in response['data']])

    def test_get_alerts_should_fall_back_to_the_event_time_when_order_by_is_not_a_sortable_column(self):
        self._create_alert('charlie')
        self._create_alert('alpha')
        by_event_time = self._subject.get('/api/v2/alerts', query_parameters={'sort': 'asc'}).json()
        response = self._subject.get('/api/v2/alerts',
                                     query_parameters={'order_by': 'not_a_column', 'sort': 'asc'}).json()
        self.assertEqual([alert['alert_title'] for alert in by_event_time['data']],
                         [alert['alert_title'] for alert in response['data']])

    def test_get_grouped_alerts_should_order_by_title_ascending(self):
        self._create_alert('charlie')
        self._create_alert('alpha')
        self._create_alert('bravo')
        response = self._subject.get('/api/v2/alerts/grouped',
                                     query_parameters={'order_by': 'title', 'sort': 'asc'}).json()
        self.assertEqual(['alpha', 'bravo', 'charlie'],
                         [unit['alert']['alert_title'] for unit in response['data']])

    def test_merge_alert_into_a_case_should_not_fail(self):
        case_identifier = self._subject.create_dummy_case()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('/alerts/add', body).json()
        alert_identifier = response['data']['alert_id']
        body = {
            'target_case_id': case_identifier,
            'iocs_import_list': [],
            'assets_import_list': []
        }
        response = self._subject.create(f'/alerts/merge/{alert_identifier}', body)
        # TODO should be 201
        self.assertEqual(200, response.status_code)

    def _create_alert_with_ioc_and_assets(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_iocs': [{'ioc_value': 'evil.example', 'ioc_tlp_id': 1, 'ioc_type_id': 2}],
            'alert_assets': [{'asset_type_id': 1, 'asset_name': 'kept'},
                             {'asset_type_id': 1, 'asset_name': 'dropped'}],
        }
        return self._subject.create('/api/v2/alerts', body).json()

    def test_escalate_alert_should_return_200_when_import_lists_are_omitted(self):
        alert = self._create_alert_with_ioc_and_assets()
        response = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}',
                                        {'case_title': 'escalated'})
        self.assertEqual(200, response.status_code)

    def test_merge_alert_should_return_200_when_import_lists_are_omitted(self):
        case_identifier = self._subject.create_dummy_case()
        alert = self._create_alert_with_ioc_and_assets()
        response = self._subject.create(f'/api/v2/alerts/merge/{alert["alert_id"]}',
                                        {'target_case_id': case_identifier})
        self.assertEqual(200, response.status_code)

    def test_escalate_alert_should_import_only_the_selected_iocs_and_assets(self):
        alert = self._create_alert_with_ioc_and_assets()
        kept_asset = next(asset for asset in alert['assets'] if asset['asset_name'] == 'kept')
        body = {
            'case_title': 'escalated',
            'iocs_import_list': [alert['iocs'][0]['ioc_uuid']],
            'assets_import_list': [kept_asset['asset_uuid']],
        }
        case = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}', body).json()

        iocs = self._subject.get(f'/api/v2/cases/{case["case_id"]}/iocs').json()['data']
        assets = self._subject.get(f'/api/v2/cases/{case["case_id"]}/assets').json()['data']
        self.assertEqual(['evil.example'], [ioc['ioc_value'] for ioc in iocs])
        self.assertEqual(['kept'], [asset['asset_name'] for asset in assets])

    def _import_everything_of(self, *alerts):
        return {
            'iocs_import_list': [ioc['ioc_uuid'] for alert in alerts for ioc in alert['iocs']],
            'assets_import_list': [asset['asset_uuid'] for alert in alerts for asset in alert['assets']],
        }

    def _escalate_alert_into_a_case(self):
        """Escalate an alert with an IOC and two assets, importing them all.

        Returns the alert and the identifier of the case it was escalated to."""
        alert = self._create_alert_with_ioc_and_assets()
        body = {'case_title': 'first', **self._import_everything_of(alert)}
        case = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}', body).json()
        return alert, case['case_id']

    def _batch_escalate(self, *alerts):
        body = {
            'alert_ids': ','.join(str(alert['alert_id']) for alert in alerts),
            'case_title': 'second',
            **self._import_everything_of(*alerts),
        }
        return self._subject.create('/api/v2/alerts/batch/escalate', body).json()['case_id']

    def _get_case_observables(self, case_identifier):
        iocs = self._subject.get(f'/api/v2/cases/{case_identifier}/iocs').json()['data']
        assets = self._subject.get(f'/api/v2/cases/{case_identifier}/assets').json()['data']
        return sorted(ioc['ioc_value'] for ioc in iocs), sorted(asset['asset_name'] for asset in assets)

    # Escalating an alert alone imports a copy of an IOC or asset that is
    # already in a case; escalating it with others moved it out of that case.
    def test_batch_escalate_should_leave_the_iocs_and_assets_already_in_another_case_there(self):
        alert, first_case = self._escalate_alert_into_a_case()

        self._batch_escalate(alert, self._create_alert('other'))

        self.assertEqual((['evil.example'], ['dropped', 'kept']), self._get_case_observables(first_case))

    def test_batch_escalate_should_import_a_copy_of_the_iocs_and_assets_already_in_another_case(self):
        alert, _ = self._escalate_alert_into_a_case()

        second_case = self._batch_escalate(alert, self._create_alert('other'))

        self.assertEqual((['evil.example'], ['dropped', 'kept']), self._get_case_observables(second_case))

    def test_batch_escalate_should_not_reset_the_analysis_status_of_an_asset_in_another_case(self):
        alert, first_case = self._escalate_alert_into_a_case()
        asset = self._subject.get(f'/api/v2/cases/{first_case}/assets').json()['data'][0]
        self._subject.update(f'/api/v2/cases/{first_case}/assets/{asset["asset_id"]}',
                             {'asset_type_id': 1, 'asset_name': asset['asset_name'],
                              'analysis_status_id': _ANALYSIS_STATUS_STARTED})

        self._batch_escalate(alert)

        assets = self._subject.get(f'/api/v2/cases/{first_case}/assets').json()['data']
        self.assertEqual([_ANALYSIS_STATUS_STARTED],
                         [other['analysis_status_id'] for other in assets if other['asset_id'] == asset['asset_id']])

    def _start_the_analysis_of_an_asset_of(self, case_identifier):
        asset = self._subject.get(f'/api/v2/cases/{case_identifier}/assets').json()['data'][0]
        self._subject.update(f'/api/v2/cases/{case_identifier}/assets/{asset["asset_id"]}',
                             {'asset_type_id': 1, 'asset_name': asset['asset_name'],
                              'analysis_status_id': _ANALYSIS_STATUS_STARTED})
        return asset['asset_id']

    def _get_analysis_status(self, case_identifier, asset_identifier):
        return self._subject.get(f'/api/v2/cases/{case_identifier}/assets/{asset_identifier}').json()['analysis_status_id']

    def _get_ioc_links(self, case_identifier):
        """`{asset name: [IOC id]}` of the assets of the case."""
        assets = self._subject.get(f'/api/v2/cases/{case_identifier}/assets').json()['data']
        return {asset['asset_name']: [ioc['ioc_id'] for ioc in self._subject.get(
                    f'/api/v2/cases/{case_identifier}/assets/{asset["asset_id"]}').json()['iocs']]
                for asset in assets}

    def _get_ioc_identifiers(self, case_identifier):
        return [ioc['ioc_id'] for ioc in self._subject.get(f'/api/v2/cases/{case_identifier}/iocs').json()['data']]

    def _merge(self, alert, case_identifier):
        body = {'target_case_id': case_identifier, **self._import_everything_of(alert)}
        return self._subject.create(f'/api/v2/alerts/merge/{alert["alert_id"]}', body)

    def test_escalate_alert_should_not_reset_the_analysis_status_of_an_asset_in_another_case(self):
        alert, first_case = self._escalate_alert_into_a_case()
        asset_identifier = self._start_the_analysis_of_an_asset_of(first_case)

        self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}',
                             {'case_title': 'again', **self._import_everything_of(alert)})

        self.assertEqual(_ANALYSIS_STATUS_STARTED, self._get_analysis_status(first_case, asset_identifier))

    # Merging an alert already escalated moved its IOCs and assets out of
    # the case they were in, leaving that case's assets linked to IOCs of
    # another case; it imports copies, as escalating does.
    def test_merge_alert_should_leave_the_iocs_and_assets_already_in_another_case_there(self):
        alert, first_case = self._escalate_alert_into_a_case()

        self._merge(alert, self._subject.create_dummy_case())

        self.assertEqual((['evil.example'], ['dropped', 'kept']), self._get_case_observables(first_case))

    def test_merge_alert_should_keep_the_links_of_the_assets_already_in_another_case(self):
        alert, first_case = self._escalate_alert_into_a_case()
        ioc_identifiers = self._get_ioc_identifiers(first_case)

        self._merge(alert, self._subject.create_dummy_case())

        self.assertEqual({'dropped': ioc_identifiers, 'kept': ioc_identifiers}, self._get_ioc_links(first_case))

    def test_merge_alert_should_import_a_copy_of_the_iocs_and_assets_already_in_another_case(self):
        alert, _ = self._escalate_alert_into_a_case()
        second_case = self._subject.create_dummy_case()

        self._merge(alert, second_case)

        self.assertEqual((['evil.example'], ['dropped', 'kept']), self._get_case_observables(second_case))

    def test_merge_alert_should_link_the_copied_assets_to_the_copied_iocs(self):
        alert, _ = self._escalate_alert_into_a_case()
        second_case = self._subject.create_dummy_case()

        self._merge(alert, second_case)

        ioc_identifiers = self._get_ioc_identifiers(second_case)
        self.assertEqual({'dropped': ioc_identifiers, 'kept': ioc_identifiers}, self._get_ioc_links(second_case))

    def test_merge_alert_should_not_reset_the_analysis_status_of_an_asset_in_another_case(self):
        alert, first_case = self._escalate_alert_into_a_case()
        asset_identifier = self._start_the_analysis_of_an_asset_of(first_case)

        self._merge(alert, self._subject.create_dummy_case())

        self.assertEqual(_ANALYSIS_STATUS_STARTED, self._get_analysis_status(first_case, asset_identifier))

    def test_merge_alert_should_use_the_iocs_and_assets_the_case_already_has(self):
        alert, first_case = self._escalate_alert_into_a_case()
        ioc_identifiers = self._get_ioc_identifiers(first_case)
        asset_identifier = self._start_the_analysis_of_an_asset_of(first_case)

        response = self._merge(alert, first_case)

        self.assertEqual(200, response.status_code)
        self.assertEqual((['evil.example'], ['dropped', 'kept']), self._get_case_observables(first_case))
        self.assertEqual(ioc_identifiers, self._get_ioc_identifiers(first_case))
        self.assertEqual(_ANALYSIS_STATUS_STARTED, self._get_analysis_status(first_case, asset_identifier))

    def test_escalate_alert_should_return_400_when_the_case_template_does_not_exist(self):
        alert = self._create_alert('title')
        response = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}',
                                        {'case_template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        self.assertEqual(400, response.status_code)

    def test_escalate_alert_should_leave_the_alert_as_it_was_when_the_case_template_does_not_exist(self):
        alert = self._create_alert('title')
        self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}',
                             {'case_template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        alert = self._subject.get(f'/api/v2/alerts/{alert["alert_id"]}').json()
        self.assertEqual(_STATUS_ASSIGNED, alert['alert_status_id'])
        self.assertEqual([], alert['cases'])

    def test_escalate_alert_should_return_400_when_the_case_template_identifier_is_not_a_number(self):
        alert = self._create_alert('title')
        response = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}',
                                        {'case_template_id': 'ransomware'})
        self.assertEqual(400, response.status_code)

    def test_batch_escalate_should_return_400_when_the_case_template_does_not_exist(self):
        alert = self._create_alert('title')
        response = self._subject.create('/api/v2/alerts/batch/escalate',
                                        {'alert_ids': str(alert['alert_id']),
                                         'case_template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        self.assertEqual(400, response.status_code)

    def test_batch_escalate_should_leave_the_alerts_as_they_were_when_the_case_template_does_not_exist(self):
        alert = self._create_alert('title')
        self._subject.create('/api/v2/alerts/batch/escalate',
                             {'alert_ids': str(alert['alert_id']),
                              'case_template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        alert = self._subject.get(f'/api/v2/alerts/{alert["alert_id"]}').json()
        self.assertEqual(_STATUS_ASSIGNED, alert['alert_status_id'])
        self.assertEqual([], alert['cases'])

    def test_create_customer_should_return_400_when_user_has_customer_alert_right(self):
        group_identifier = self._subject.create_dummy_group([IRIS_PERMISSION_ALERTS_WRITE])
        user = self._subject.create_dummy_user()
        body = {'groups_membership': [group_identifier]}
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update', body)

        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = user.create('/api/v2/alerts', body)
        self.assertEqual(400, response.status_code)

    def test_get_alert_should_return_200(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.get(f'/api/v2/alerts/{identifier}')
        self.assertEqual(200, response.status_code)

    def test_get_alert_should_return_alert_title(self):
        alert_title = 'title_test'
        body = {
            'alert_title': alert_title,
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.get(f'/api/v2/alerts/{identifier}').json()
        self.assertEqual(alert_title, response['alert_title'])

    def test_get_alert_should_return_alert_uuid(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        uuid = response['alert_uuid']
        response = self._subject.get(f'/api/v2/alerts/{identifier}').json()
        self.assertEqual(uuid, response['alert_uuid'])

    def test_get_alert_should_return_404_when_alert_not_found(self):
        response = self._subject.get(f'/api/v2/alerts/{_IDENTIFIER_FOR_NONEXISTENT_OBJECT}')
        self.assertEqual(404, response.status_code)

    def test_get_alert_should_return_403_when_user_has_no_permission_to_read_alert(self):
        user = self._subject.create_dummy_user()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.get(f'/api/v2/alerts/{identifier}')
        self.assertEqual(403, response.status_code)

    def test_get_alert_should_return_404_when_user_has_no_customer_access(self):
        group_identifier = self._subject.create_dummy_group([IRIS_PERMISSION_ALERTS_READ])
        user = self._subject.create_dummy_user()
        body = {'groups_membership': [group_identifier]}
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update', body)

        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.get(f'/api/v2/alerts/{identifier}')
        self.assertEqual(404, response.status_code)

    def test_update_alert_should_return_200(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_title': 'new_title'})
        self.assertEqual(200, response.status_code)

    def test_update_alert_should_return_alert_title(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        alert_title = 'new_title'
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_title': alert_title}).json()
        self.assertEqual(alert_title, response['alert_title'])

    def test_update_alert_should_unassign_owner_when_alert_owner_id_is_null(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_owner_id': ADMINISTRATOR_USER_IDENTIFIER
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_owner_id': None}).json()
        self.assertIsNone(response['alert_owner_id'])

    def test_update_alert_should_unassign_owner_when_alert_owner_id_is_minus_one(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_owner_id': ADMINISTRATOR_USER_IDENTIFIER
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_owner_id': -1}).json()
        self.assertIsNone(response['alert_owner_id'])

    def test_update_alert_should_assign_caller_when_alert_is_unowned_and_owner_is_omitted(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_title': 'new_title'}).json()
        self.assertEqual(ADMINISTRATOR_USER_IDENTIFIER, response['alert_owner_id'])

    def test_update_alert_should_return_alert_description(self):
        body = {
            'alert_title': 'title',
            'alert_description': 'description',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        alert_description = 'new_description'
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_description': alert_description}).json()
        self.assertEqual(alert_description, response['alert_description'])

    def test_update_alert_should_not_change_alert_title_when_only_description_is_updated(self):
        body = {
            'alert_title': 'title',
            'alert_description': 'description',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_description': 'new_description'}).json()
        self.assertEqual('title', response['alert_title'])

    def test_update_alert_should_return_alert_uuid(self):
        alert_title = 'new_title'
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        uuid = response['alert_uuid']
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_title': alert_title}).json()
        self.assertEqual(uuid, response['alert_uuid'])

    def test_update_alert_should_return_404_when_alert_not_found(self):
        response = self._subject.update(f'/api/v2/alerts/{_IDENTIFIER_FOR_NONEXISTENT_OBJECT}', {'alert_title': 'alert_title'})
        self.assertEqual(404, response.status_code)

    def test_update_alert_should_return_403_when_user_has_no_permission_to_read_alert(self):
        user = self._subject.create_dummy_user()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.update(f'/api/v2/alerts/{identifier}', {})
        self.assertEqual(403, response.status_code)

    def test_update_alert_should_return_404_when_user_has_no_customer_access(self):
        group_identifier = self._subject.create_dummy_group([IRIS_PERMISSION_ALERTS_WRITE])
        user = self._subject.create_dummy_user()
        body = {'groups_membership': [group_identifier]}
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update', body)

        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.update(f'/api/v2/alerts/{identifier}', {'alert_title': 'new_title'})
        self.assertEqual(404, response.status_code)

    def test_update_alert_should_update_alert_context(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        alert_context = {'context_key': 'key'}
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_context': alert_context}).json()
        self.assertEqual(alert_context, response['alert_context'])

    def test_update_alert_should_update_alert_source_content(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        alert_source_content = {
            '_id': '603f704aaf7417985bbf3b22',
            'contextId': '206e2965-6533-48a6-ba9e-794364a84bf9',
            'description': 'Contoso user performed 11 suspicious activities MITRE'
        }
        response = self._subject.update(f'/api/v2/alerts/{identifier}', {'alert_source_content': alert_source_content}).json()
        self.assertEqual(alert_source_content, response['alert_source_content'])

    # Every write below brings a tag of its own and one shared with the
    # other writes of its batch. Both are new, so each load registers
    # tags: that I/O is where a request used to hand the worker over
    # while its alert sat on the shared schema, and the shared tag is
    # the one concurrent requests raced to insert. Tags outlive
    # clear_database(), so batches are named after the first alert of the
    # test, whose identifier no other run gets.

    def _create_alerts_to_write_concurrently(self):
        return [self._create_alert(f'alert {index}')['alert_id'] for index in range(_CONCURRENT_ALERTS)]

    def _update_alert_concurrently(self, identifier, batch):
        body = {
            'alert_description': f'for {identifier} in {batch}',
            'alert_tags': f'owner:{identifier}-{batch},batch:{batch}',
        }
        return self._subject.update(f'/api/v2/alerts/{identifier}', body)

    def _create_alert_concurrently(self, index, batch):
        body = {
            'alert_title': f'created {index}',
            'alert_severity_id': _SEVERITY_MEDIUM,
            'alert_status_id': _STATUS_ASSIGNED,
            'alert_customer_id': IRIS_INITIAL_CUSTOMER_IDENTIFIER,
            'alert_tags': f'created:{index}-{batch},batch:{batch}',
        }
        return self._subject.create(_ALERTS_URL, body)

    def _escalate_alert_concurrently(self, identifier, batch):
        body = {
            'case_title': f'escalated {identifier}',
            'case_tags': f'batch:{batch}',
        }
        return self._subject.create(f'/api/v2/alerts/escalate/{identifier}', body)

    def test_concurrent_updates_should_each_update_the_alert_they_name(self):
        identifiers = self._create_alerts_to_write_concurrently()

        for round_index in range(_CONCURRENT_ROUNDS):
            batch = f'{identifiers[0]}.{round_index}'
            with ThreadPoolExecutor(max_workers=_CONCURRENT_WRITERS) as executor:
                responses = list(executor.map(self._update_alert_concurrently, identifiers,
                                              [batch] * len(identifiers)))

            for identifier, response in zip(identifiers, responses):
                self.assertEqual(200, response.status_code)
                self.assertEqual(identifier, response.json()['alert_id'])
            for identifier in identifiers:
                alert = self._subject.get(f'/api/v2/alerts/{identifier}').json()
                self.assertEqual(f'for {identifier} in {batch}', alert['alert_description'])
                self.assertEqual(f'owner:{identifier}-{batch},batch:{batch}', alert['alert_tags'])

    def test_concurrent_creates_should_not_overwrite_the_alerts_being_updated(self):
        identifiers = self._create_alerts_to_write_concurrently()
        batch = f'{identifiers[0]}.mixed'

        with ThreadPoolExecutor(max_workers=_CONCURRENT_WRITERS) as executor:
            writes = []
            for index, identifier in enumerate(identifiers):
                writes.append(executor.submit(self._create_alert_concurrently, index, batch))
                writes.append(executor.submit(self._update_alert_concurrently, identifier, batch))
            creates = [write.result() for write in writes[0::2]]
            updates = [write.result() for write in writes[1::2]]

        self.assertEqual([201] * len(creates), [response.status_code for response in creates])
        self.assertEqual([200] * len(updates), [response.status_code for response in updates])
        created_identifiers = {response.json()['alert_id'] for response in creates}
        self.assertEqual(len(creates), len(created_identifiers))
        self.assertFalse(created_identifiers & set(identifiers))
        for index, identifier in enumerate(identifiers):
            alert = self._subject.get(f'/api/v2/alerts/{identifier}').json()
            self.assertEqual(f'alert {index}', alert['alert_title'])
            self.assertEqual(f'for {identifier} in {batch}', alert['alert_description'])

    def test_concurrent_escalations_should_each_create_their_case_with_the_shared_new_tag(self):
        identifiers = self._create_alerts_to_write_concurrently()
        batch = f'{identifiers[0]}.escalated'

        with ThreadPoolExecutor(max_workers=_CONCURRENT_WRITERS) as executor:
            responses = list(executor.map(self._escalate_alert_concurrently, identifiers,
                                          [batch] * len(identifiers)))

        self.assertEqual([200] * len(responses), [response.status_code for response in responses])
        case_identifiers = {response.json()['case_id'] for response in responses}
        self.assertEqual(len(identifiers), len(case_identifiers))
        tags = [self._subject.get(f'/api/v2/cases/{case_identifier}').json()['tags']
                for case_identifier in case_identifiers]
        self.assertEqual({f'batch:{batch}'}, {tag['tag_title'] for case_tags in tags for tag in case_tags})
        self.assertEqual(1, len({tag['id'] for case_tags in tags for tag in case_tags}))
        self.assertEqual([1] * len(tags), [len(case_tags) for case_tags in tags])

    def test_create_alert_should_return_asset_name_when_we_add_asset(self):
        asset_name = 'My super asset'
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_assets': [{
            'asset_name': asset_name,
            'asset_description': 'Asset description',
            'asset_type_id': 1,
            'asset_ip': '1.1.1.1',
            'asset_domain': '',
            'asset_tags': 'tag1,tag2',
            }]
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual(asset_name, response['assets'][0]['asset_name'])

    def test_create_alert_should_return_ioc_value_when_we_add_ioc(self):
        ioc_value = 'Tarzan 5'
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
            'alert_iocs': [{
                'ioc_value': ioc_value,
                'ioc_description': 'description of Tarzan',
                'ioc_tlp_id': 1,
                'ioc_type_id': 2,
                'ioc_tags': 'tag1,tag2',
            }]
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        self.assertEqual(ioc_value, response['iocs'][0]['ioc_value'])

    def test_delete_alert_should_return_204(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.delete(f'/api/v2/alerts/{identifier}')
        self.assertEqual(204, response.status_code)

    def test_delete_alert_should_return_404_when_alert_not_found(self):
        response = self._subject.delete(f'/api/v2/alerts/{_IDENTIFIER_FOR_NONEXISTENT_OBJECT}')
        self.assertEqual(404, response.status_code)

    def test_delete_alert_should_return_403_when_user_has_no_permission_to_delete_alert(self):
        user = self._subject.create_dummy_user()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.delete(f'/api/v2/alerts/{identifier}')
        self.assertEqual(403, response.status_code)

    def test_delete_alert_should_return_404_when_user_has_no_customer_access(self):
        group_identifier = self._subject.create_dummy_group([IRIS_PERMISSION_ALERTS_DELETE])
        user = self._subject.create_dummy_user()
        body = {'groups_membership': [group_identifier]}
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update', body)

        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.delete(f'/api/v2/alerts/{identifier}')
        self.assertEqual(404, response.status_code)

    def test_get_alert_should_return_404_after_delete_alert(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        self._subject.delete(f'/api/v2/alerts/{identifier}')
        response = self._subject.get(f'/api/v2/alerts/{identifier}')
        self.assertEqual(404, response.status_code)

    def test_get_related_alerts_should_return_200(self):
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = self._subject.get(f'/api/v2/alerts/{identifier}/related-alerts')
        self.assertEqual(200, response.status_code)

    def test_get_related_alerts_should_return_404_when_alert_not_found(self):
        response = self._subject.get(f'/api/v2/alerts/{_IDENTIFIER_FOR_NONEXISTENT_OBJECT}/related-alerts')
        self.assertEqual(404, response.status_code)

    def test_get_related_alerts_should_return_403_when_user_has_no_permission_to_get_alert(self):
        user = self._subject.create_dummy_user()
        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1
        }
        response = self._subject.create('api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.get(f'/api/v2/alerts/{identifier}/related-alerts')
        self.assertEqual(403, response.status_code)

    def test_get_related_alerts_should_return_404_when_user_has_no_customer_access(self):
        body = {
            'group_name': 'Customer read',
            'group_description': 'Group with customers can read alert',
            'group_permissions': [IRIS_PERMISSION_ALERTS_READ]
        }
        response = self._subject.create('/manage/groups/add', body).json()
        group_identifier = response['data']['group_id']
        user = self._subject.create_dummy_user()
        body = {'groups_membership': [group_identifier]}
        self._subject.create(f'/manage/users/{user.get_identifier()}/groups/update', body)

        body = {
            'alert_title': 'title',
            'alert_severity_id': 4,
            'alert_status_id': 3,
            'alert_customer_id': 1,
        }
        response = self._subject.create('/api/v2/alerts', body).json()
        identifier = response['alert_id']
        response = user.get(f'/api/v2/alerts/{identifier}/related-alerts')
        self.assertEqual(404, response.status_code)


class TestsRestAlertsSearchQuery(TestCase):
    """The `query` search expression on the two alert listings.

    The grammar and the SQL it compiles to are covered by the unit suite
    under `source/tests/app/datamgmt/lucene`. What is checked here is the
    round trip — query string to route to business to database — plus the
    three things only a live stack can prove: that the flat and grouped
    listings answer the same expression identically, that a bad
    expression comes back as a 400 pointing at the offending character,
    and that no expression widens what a tenant-scoped user sees.
    """

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def _create_alert(self, alert_title, **overrides):
        body = {
            'alert_title': alert_title,
            'alert_severity_id': _SEVERITY_MEDIUM,
            'alert_status_id': _STATUS_ASSIGNED,
            'alert_customer_id': IRIS_INITIAL_CUSTOMER_IDENTIFIER,
        }
        body.update(overrides)
        return self._subject.create(_ALERTS_URL, body).json()

    def _titles(self, query):
        response = self._subject.get(_ALERTS_URL, query_parameters={'query': query}).json()
        return sorted(alert['alert_title'] for alert in response['data'])

    def _grouped_titles(self, query):
        response = self._subject.get(_GROUPED_ALERTS_URL,
                                     query_parameters={'query': query}).json()
        return sorted(unit['alert']['alert_title'] for unit in response['data'])

    def test_get_alerts_should_narrow_on_a_field_less_term(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self.assertEqual(['phishing campaign'], self._titles('phishing'))

    def test_get_alerts_should_search_every_default_column_for_a_field_less_term(self):
        self._create_alert('nothing in the title', alert_source='crowdstrike')
        self._create_alert('nothing anywhere')
        self.assertEqual(['nothing in the title'], self._titles('crowdstrike'))

    def test_get_alerts_should_narrow_on_a_field_alias(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self.assertEqual(['malware beacon'], self._titles('title:beacon'))

    def test_get_alerts_should_not_match_another_column_when_the_field_is_named(self):
        self._create_alert('nothing in the title', alert_source='crowdstrike')
        self.assertEqual([], self._titles('title:crowdstrike'))

    def test_get_alerts_should_resolve_a_status_name(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['already closed'], self._titles('status:Closed'))

    def test_get_alerts_should_resolve_a_status_name_case_insensitively(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['already closed'], self._titles('status:closed'))

    def test_get_alerts_should_compare_severities_by_rank(self):
        self._create_alert('medium one')
        self._create_alert('high one', alert_severity_id=_SEVERITY_HIGH)
        self._create_alert('critical one', alert_severity_id=_SEVERITY_CRITICAL)
        self.assertEqual(['critical one', 'high one'], self._titles('severity:>=High'))

    def test_get_alerts_should_combine_clauses_with_an_implicit_and(self):
        self._create_alert('malware beacon', alert_severity_id=_SEVERITY_HIGH)
        self._create_alert('malware dropper', alert_severity_id=_SEVERITY_HIGH)
        self._create_alert('phishing beacon')
        self.assertEqual(['malware beacon'], self._titles('title:beacon severity:High'))

    def test_get_alerts_should_combine_clauses_with_an_or(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self._create_alert('unrelated noise')
        self.assertEqual(['malware beacon', 'phishing campaign'],
                         self._titles('title:phishing OR title:beacon'))

    def test_get_alerts_should_negate_a_clause(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['still open'], self._titles('-status:Closed'))

    def test_get_alerts_should_group_an_or_under_a_negation(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self._create_alert('unrelated noise')
        self.assertEqual(['unrelated noise'],
                         self._titles('NOT (title:phishing OR title:beacon)'))

    def test_get_alerts_should_match_a_quoted_phrase(self):
        self._create_alert('brute force detected')
        self._create_alert('force brute detected')
        self.assertEqual(['brute force detected'], self._titles('title:"brute force"'))

    def test_get_alerts_should_translate_a_wildcard(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self.assertEqual(['phishing campaign'], self._titles('title:phish*'))

    def test_get_alerts_should_not_treat_a_percent_sign_as_a_wildcard(self):
        # Regression guard: an unescaped `%` would turn `title:100%` into
        # "every title starting with 100".
        self._create_alert('100% packet loss')
        self._create_alert('1000 events dropped')
        self.assertEqual(['100% packet loss'], self._titles('title:100%'))

    def test_get_alerts_should_support_the_is_open_macro(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['still open'], self._titles('is:open'))

    def test_get_alerts_should_support_the_is_closed_macro(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['already closed'], self._titles('is:closed'))

    def test_get_alerts_should_resolve_owner_me_against_the_caller(self):
        self._create_alert('mine', alert_owner_id=ADMINISTRATOR_USER_IDENTIFIER)
        self._create_alert('nobodys')
        self.assertEqual(['mine'], self._titles('owner:me'))

    def test_get_alerts_should_resolve_owner_none(self):
        self._create_alert('mine', alert_owner_id=ADMINISTRATOR_USER_IDENTIFIER)
        self._create_alert('nobodys')
        self.assertEqual(['nobodys'], self._titles('owner:none'))

    def test_get_alerts_should_resolve_an_owner_login(self):
        self._create_alert('mine', alert_owner_id=ADMINISTRATOR_USER_IDENTIFIER)
        self._create_alert('nobodys')
        self.assertEqual(['mine'], self._titles('owner:administrator'))

    def test_get_alerts_should_match_a_context_json_path(self):
        self._create_alert('with context', alert_context={'rule_name': 'brute force'})
        self._create_alert('without context')
        self.assertEqual(['with context'], self._titles('context.rule_name:"brute force"'))

    def test_get_alerts_should_accept_a_raw_column_name(self):
        self._create_alert('phishing campaign')
        self._create_alert('malware beacon')
        self.assertEqual(['malware beacon'], self._titles('alert_title:beacon'))

    def test_get_alerts_should_apply_the_query_on_top_of_the_scalar_filters(self):
        self._create_alert('malware beacon', alert_severity_id=_SEVERITY_HIGH)
        self._create_alert('malware beacon')
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'alert_severity_id': _SEVERITY_HIGH,
                                                       'query': 'title:beacon'}).json()
        self.assertEqual(1, response['total'])

    def test_get_alerts_should_return_an_empty_page_when_nothing_matches(self):
        self._create_alert('phishing campaign')
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'query': 'title:nothing'}).json()
        self.assertEqual(0, response['total'])

    def test_get_alerts_should_ignore_an_empty_query(self):
        self._create_alert('phishing campaign')
        response = self._subject.get(_ALERTS_URL, query_parameters={'query': ''}).json()
        self.assertEqual(1, response['total'])

    def test_get_grouped_alerts_should_narrow_like_the_flat_listing(self):
        self._create_alert('phishing campaign', alert_severity_id=_SEVERITY_HIGH)
        self._create_alert('malware beacon')
        self._create_alert('unrelated noise', alert_severity_id=_SEVERITY_CRITICAL)
        query = 'severity:>=High -title:noise'
        self.assertEqual(self._titles(query), self._grouped_titles(query))

    def test_get_grouped_alerts_should_resolve_a_status_name(self):
        self._create_alert('still open')
        self._create_alert('already closed', alert_status_id=_STATUS_CLOSED)
        self.assertEqual(['already closed'], self._grouped_titles('status:Closed'))

    def test_get_alerts_should_return_400_when_the_expression_has_a_syntax_error(self):
        response = self._subject.get(_ALERTS_URL, query_parameters={'query': 'title:('})
        self.assertEqual(400, response.status_code)

    def test_get_alerts_should_return_the_offending_position_of_a_syntax_error(self):
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'query': 'title:('}).json()
        self.assertEqual(7, response['data']['position'])

    def test_get_alerts_should_return_400_when_a_quoted_phrase_is_unterminated(self):
        response = self._subject.get(_ALERTS_URL, query_parameters={'query': 'title:"open'})
        self.assertEqual(400, response.status_code)

    def test_get_alerts_should_return_400_when_the_expression_uses_fuzzy_search(self):
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'query': 'title:beacon~2'}).json()
        self.assertIn('not supported', response['message'])

    def test_get_alerts_should_return_400_when_the_field_is_unknown(self):
        response = self._subject.get(_ALERTS_URL, query_parameters={'query': 'bogus:1'})
        self.assertEqual(400, response.status_code)

    def test_get_alerts_should_suggest_an_alias_on_a_near_miss(self):
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'query': 'titel:beacon'}).json()
        self.assertIn("did you mean 'title'", response['message'])

    def test_get_alerts_should_return_400_when_a_status_name_does_not_exist(self):
        response = self._subject.get(_ALERTS_URL,
                                     query_parameters={'query': 'status:Nope'}).json()
        self.assertIn("No status matches 'Nope'", response['message'])

    def test_get_grouped_alerts_should_return_400_when_the_expression_has_a_syntax_error(self):
        response = self._subject.get(_GROUPED_ALERTS_URL, query_parameters={'query': 'title:('})
        self.assertEqual(400, response.status_code)

    def _customer_scoped_reader(self):
        """A non-admin who can read alerts, but only for the initial customer."""
        user = self._subject.create_dummy_user(permissions=[IRIS_PERMISSION_ALERTS_READ])
        self._subject.create(
            f'/manage/users/{user.get_identifier()}/customers/update',
            {'customers_membership': [IRIS_INITIAL_CUSTOMER_IDENTIFIER]}
        )
        return user

    def test_get_alerts_should_not_return_an_alert_from_a_customer_the_user_cannot_see(self):
        other_customer = self._subject.create_dummy_customer()
        self._create_alert('visible tenancy alert')
        self._create_alert('hidden tenancy alert', alert_customer_id=other_customer)
        user = self._customer_scoped_reader()

        response = user.get(_ALERTS_URL, query_parameters={'query': 'tenancy'}).json()

        self.assertEqual(['visible tenancy alert'],
                         [alert['alert_title'] for alert in response['data']])

    def test_get_alerts_should_not_widen_the_customer_scope_with_an_or(self):
        # The compiled expression is one more conjunct next to the tenancy
        # predicate, so naming another customer explicitly resolves but
        # still matches nothing.
        other_customer = self._subject.create_dummy_customer()
        customers = self._subject.get('/manage/customers/list').json()
        other_name = next(customer['customer_name'] for customer in customers['data']
                          if customer['customer_id'] == other_customer)
        self._create_alert('visible tenancy alert')
        self._create_alert('hidden tenancy alert', alert_customer_id=other_customer)
        user = self._customer_scoped_reader()

        query = f'customer:"{other_name}" OR title:visible'
        response = user.get(_ALERTS_URL, query_parameters={'query': query}).json()

        self.assertEqual(['visible tenancy alert'],
                         [alert['alert_title'] for alert in response['data']])

    def test_get_grouped_alerts_should_not_return_an_alert_from_an_unseen_customer(self):
        other_customer = self._subject.create_dummy_customer()
        self._create_alert('visible tenancy alert')
        self._create_alert('hidden tenancy alert', alert_customer_id=other_customer)
        user = self._customer_scoped_reader()

        response = user.get(_GROUPED_ALERTS_URL,
                            query_parameters={'query': 'tenancy'}).json()

        self.assertEqual(['visible tenancy alert'],
                         [unit['alert']['alert_title'] for unit in response['data']])

    def test_get_alerts_search_schema_should_return_200(self):
        response = self._subject.get(_SEARCH_SCHEMA_URL)
        self.assertEqual(200, response.status_code)

    def test_get_alerts_search_schema_should_describe_the_status_field(self):
        response = self._subject.get(_SEARCH_SCHEMA_URL).json()
        status = next(field for field in response['fields'] if field['alias'] == 'status')
        self.assertTrue(status['enumerable'])

    def test_get_alerts_search_schema_should_list_the_synonyms_of_a_field(self):
        response = self._subject.get(_SEARCH_SCHEMA_URL).json()
        description = next(field for field in response['fields']
                           if field['alias'] == 'description')
        self.assertIn('desc', description['synonyms'])

    def test_get_alerts_search_schema_should_list_the_is_macro_values(self):
        response = self._subject.get(_SEARCH_SCHEMA_URL).json()
        macro = next(field for field in response['fields'] if field['alias'] == 'is')
        self.assertIn('open', macro['values'])

    def test_get_alerts_search_schema_should_return_403_when_user_has_no_permission(self):
        user = self._subject.create_dummy_user()
        response = user.get(_SEARCH_SCHEMA_URL)
        self.assertEqual(403, response.status_code)
