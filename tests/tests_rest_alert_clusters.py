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

from unittest import TestCase

from iris import Iris
from iris import IRIS_PERMISSION_ALERT_CLUSTERS_WRITE

_IDENTIFIER_FOR_NONEXISTENT_OBJECT = 123456789
_OPEN_STATUS_ID = 1  # seeded first by create_safe_alert_cluster_status
_DISMISSED_STATUS_ID = 3
_ESCALATED_STATUS_ID = 4
_ALERT_CLOSED_STATUS_ID = 6  # seeded by create_safe_alert_status


def _alert_body():
    return {
        'alert_title': 'title',
        'alert_severity_id': 4,
        'alert_status_id': 3,
        'alert_customer_id': 1,
    }


def _alert_body_with(iocs=(), assets=()):
    body = _alert_body()
    body['alert_iocs'] = [{'ioc_value': value, 'ioc_tlp_id': 1, 'ioc_type_id': 2} for value in iocs]
    body['alert_assets'] = [{'asset_type_id': 1, 'asset_name': name} for name in assets]
    return body


def _cluster_body(**overrides):
    body = {
        'cluster_title': 'Test cluster',
        'cluster_description': 'Grouping brute-force alerts',
        'cluster_status_id': _OPEN_STATUS_ID,
        'cluster_customer_id': 1,
    }
    body.update(overrides)
    return body


class TestsRestAlertClusters(TestCase):

    def setUp(self) -> None:
        self._subject = Iris()

    def tearDown(self):
        self._subject.clear_database()

    def test_create_cluster_should_return_201(self):
        response = self._subject.create('/api/v2/alert-clusters', _cluster_body())
        self.assertEqual(201, response.status_code)

    def test_create_cluster_persists_title(self):
        response = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self.assertEqual('Test cluster', response['cluster_title'])

    def test_create_cluster_without_permission_returns_403(self):
        user = self._subject.create_dummy_user()
        response = user.create('/api/v2/alert-clusters', _cluster_body())
        self.assertEqual(403, response.status_code)

    def test_read_cluster_returns_200(self):
        created = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        response = self._subject.get(f'/api/v2/alert-clusters/{created["cluster_id"]}')
        self.assertEqual(200, response.status_code)

    def test_read_nonexistent_cluster_returns_404(self):
        response = self._subject.get(f'/api/v2/alert-clusters/{_IDENTIFIER_FOR_NONEXISTENT_OBJECT}')
        self.assertEqual(404, response.status_code)

    def test_update_cannot_change_customer_id(self):
        created = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        # Attempt to move to a different customer — must be silently stripped.
        response = self._subject.update(
            f'/api/v2/alert-clusters/{created["cluster_id"]}',
            {'cluster_customer_id': 9999, 'cluster_title': 'Renamed'}
        ).json()
        self.assertEqual(1, response['cluster_customer_id'])
        self.assertEqual('Renamed', response['cluster_title'])

    def test_delete_cluster_returns_204(self):
        created = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        response = self._subject.delete(f'/api/v2/alert-clusters/{created["cluster_id"]}')
        self.assertEqual(204, response.status_code)

    def test_add_alerts_attaches_alerts(self):
        alert = self._subject.create('/api/v2/alerts', _alert_body()).json()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        response = self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': [alert['alert_id']]}
        )
        self.assertEqual(200, response.status_code)
        self.assertIn(alert['alert_id'], response.json()['alert_ids'])

    def test_add_alerts_rejects_cross_tenant_alert(self):
        # Different customer than the cluster — should not attach.
        other_customer = self._subject.create_dummy_customer()
        alert_body = _alert_body()
        alert_body['alert_customer_id'] = other_customer
        alert = self._subject.create('/api/v2/alerts', alert_body).json()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        response = self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': [alert['alert_id']]}
        ).json()
        self.assertNotIn(alert['alert_id'], response['alert_ids'])

    def test_escalate_creates_case_and_updates_cluster(self):
        alert = self._subject.create('/api/v2/alerts', _alert_body()).json()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': [alert['alert_id']]}
        )
        response = self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/escalate',
            {'case_title': 'Escalated cluster'}
        )
        self.assertEqual(200, response.status_code)
        payload = response.json()
        self.assertIn('case_id', payload)
        self.assertIsNotNone(payload['case_id'])

    def test_escalate_empty_cluster_returns_error(self):
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        response = self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/escalate', {}
        )
        self.assertEqual(400, response.status_code)

    def _create_cluster_of(self, *alert_bodies):
        """Open a cluster holding one alert per body.

        Returns the cluster identifier and the created alerts."""
        alerts = [self._subject.create('/api/v2/alerts', body).json() for body in alert_bodies]
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': [alert['alert_id'] for alert in alerts]}
        )
        return cluster['cluster_id'], alerts

    def _get_case_observables(self, case_identifier):
        iocs = self._subject.get(f'/api/v2/cases/{case_identifier}/iocs').json()['data']
        assets = self._subject.get(f'/api/v2/cases/{case_identifier}/assets').json()['data']
        return iocs, assets

    # Every alert carried its own copy of the shared IOC/asset, and the
    # escalation imported each copy, so the case listed them once per alert.
    def test_escalate_should_import_an_ioc_shared_by_several_alerts_once(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body_with(iocs=['evil.example']),
                                                        _alert_body_with(iocs=['evil.example']))
        case = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate', {}).json()

        iocs, _ = self._get_case_observables(case['case_id'])
        self.assertEqual(['evil.example'], [ioc['ioc_value'] for ioc in iocs])

    def test_escalate_should_import_an_asset_shared_by_several_alerts_once(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body_with(assets=['WKS-042']),
                                                        _alert_body_with(assets=['WKS-042']))
        case = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate', {}).json()

        _, assets = self._get_case_observables(case['case_id'])
        self.assertEqual(['WKS-042'], [asset['asset_name'] for asset in assets])

    def test_escalate_should_link_a_shared_asset_to_the_iocs_of_every_alert(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body_with(iocs=['one.example'], assets=['WKS-042']),
                                                        _alert_body_with(iocs=['two.example'], assets=['WKS-042']))
        case = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate', {}).json()

        iocs, assets = self._get_case_observables(case['case_id'])
        asset = self._subject.get(f'/api/v2/cases/{case["case_id"]}/assets/{assets[0]["asset_id"]}').json()
        self.assertCountEqual([ioc['ioc_id'] for ioc in iocs], [link['ioc_id'] for link in asset['iocs']])

    def test_escalate_should_import_only_the_selected_iocs_and_assets(self):
        cluster_identifier, alerts = self._create_cluster_of(
            _alert_body_with(iocs=['kept.example', 'dropped.example'], assets=['kept', 'dropped'])
        )
        kept_ioc = next(ioc for ioc in alerts[0]['iocs'] if ioc['ioc_value'] == 'kept.example')
        kept_asset = next(asset for asset in alerts[0]['assets'] if asset['asset_name'] == 'kept')
        body = {
            'iocs_import_list': [kept_ioc['ioc_uuid']],
            'assets_import_list': [kept_asset['asset_uuid']],
        }
        case = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate', body).json()

        iocs, assets = self._get_case_observables(case['case_id'])
        self.assertEqual(['kept.example'], [ioc['ioc_value'] for ioc in iocs])
        self.assertEqual(['kept'], [asset['asset_name'] for asset in assets])

    def test_escalate_should_return_400_when_an_import_list_is_not_a_list(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body_with(iocs=['evil.example']))
        response = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate',
                                        {'iocs_import_list': 'evil.example'})
        self.assertEqual(400, response.status_code)

    # `case_template_post_modifier` returns no case for an unknown template,
    # which the escalation then dereferenced: 500, with the case already made.
    def test_escalate_should_return_400_when_the_case_template_does_not_exist(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body())
        response = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate',
                                        {'template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        self.assertEqual(400, response.status_code)

    def test_escalate_should_leave_the_cluster_open_when_the_case_template_does_not_exist(self):
        cluster_identifier, _ = self._create_cluster_of(_alert_body())
        self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate',
                             {'template_id': _IDENTIFIER_FOR_NONEXISTENT_OBJECT})
        self.assertEqual(_OPEN_STATUS_ID, self._get_cluster_status(cluster_identifier))

    def test_escalate_should_apply_the_case_template(self):
        template = self._subject.create('/api/v2/manage/case-templates',
                                        {'name': 'phishing', 'title_prefix': '[PHISH]'}).json()
        self.addCleanup(self._subject.delete, f'/api/v2/manage/case-templates/{template["id"]}')
        cluster_identifier, _ = self._create_cluster_of(_alert_body())

        case = self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/escalate',
                                    {'case_title': 'escalated', 'template_id': template['id']}).json()
        case = self._subject.get(f'/api/v2/cases/{case["case_id"]}').json()
        self.assertIn('[PHISH]', case['case_name'])

    # Escalating a cluster moved the IOCs and assets of an alert already
    # escalated into another case out of that case.
    def test_escalate_should_leave_the_iocs_and_assets_already_in_another_case_there(self):
        alert = self._subject.create('/api/v2/alerts',
                                     _alert_body_with(iocs=['evil.example'], assets=['WKS-042'])).json()
        first_case = self._subject.create(f'/api/v2/alerts/escalate/{alert["alert_id"]}', {
            'iocs_import_list': [ioc['ioc_uuid'] for ioc in alert['iocs']],
            'assets_import_list': [asset['asset_uuid'] for asset in alert['assets']],
        }).json()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.create(f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
                             {'alert_ids': [alert['alert_id']]})

        self._subject.create(f'/api/v2/alert-clusters/{cluster["cluster_id"]}/escalate', {})

        iocs, assets = self._get_case_observables(first_case['case_id'])
        self.assertEqual(['evil.example'], [ioc['ioc_value'] for ioc in iocs])
        self.assertEqual(['WKS-042'], [asset['asset_name'] for asset in assets])

    def test_merge_should_import_only_the_selected_iocs_and_assets(self):
        case_identifier = self._subject.create_dummy_case()
        cluster_identifier, alerts = self._create_cluster_of(
            _alert_body_with(iocs=['kept.example', 'dropped.example'], assets=['kept', 'dropped'])
        )
        kept_ioc = next(ioc for ioc in alerts[0]['iocs'] if ioc['ioc_value'] == 'kept.example')
        kept_asset = next(asset for asset in alerts[0]['assets'] if asset['asset_name'] == 'kept')
        body = {
            'target_case_id': case_identifier,
            'iocs_import_list': [kept_ioc['ioc_uuid']],
            'assets_import_list': [kept_asset['asset_uuid']],
        }
        self._subject.create(f'/api/v2/alert-clusters/{cluster_identifier}/merge', body)

        iocs, assets = self._get_case_observables(case_identifier)
        self.assertEqual(['kept.example'], [ioc['ioc_value'] for ioc in iocs])
        self.assertEqual(['kept'], [asset['asset_name'] for asset in assets])

    def test_list_clusters_filters_by_customer(self):
        self._subject.create('/api/v2/alert-clusters', _cluster_body(cluster_title='A'))
        self._subject.create('/api/v2/alert-clusters', _cluster_body(cluster_title='B'))
        response = self._subject.get(
            '/api/v2/alert-clusters', query_parameters={'customer_id': 1, 'per_page': 100}
        ).json()
        self.assertGreaterEqual(response['total'], 2)

    def test_user_without_read_permission_cannot_list(self):
        user = self._subject.create_dummy_user(permissions=IRIS_PERMISSION_ALERT_CLUSTERS_WRITE)
        response = user.get('/api/v2/alert-clusters')
        self.assertEqual(403, response.status_code)

    def _escalate_new_cluster(self):
        """Open a cluster holding one alert and escalate it into a case.

        Returns the (cluster identifier, case identifier) pair."""
        alert = self._subject.create('/api/v2/alerts', _alert_body()).json()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': [alert['alert_id']]}
        )
        case = self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/escalate',
            {'case_title': 'Escalated cluster'}
        ).json()
        return cluster['cluster_id'], case['case_id']

    def _delete_user(self, user):
        identifier = user.get_identifier()
        self._subject.update(f'/api/v2/manage/users/{identifier}', {'user_active': False})
        return self._subject.delete(f'/api/v2/manage/users/{identifier}')

    # `cluster_case_id` has no ON DELETE clause, so a cluster still
    # pointing at the case made Postgres refuse the delete: every case
    # ever opened from a cluster was undeletable, 500 only.
    def test_delete_case_opened_from_a_cluster_should_return_204(self):
        _, case_identifier = self._escalate_new_cluster()

        response = self._subject.delete(f'/api/v2/cases/{case_identifier}')
        self.assertEqual(204, response.status_code)

    def test_delete_case_should_keep_the_cluster_it_was_escalated_from(self):
        cluster_identifier, case_identifier = self._escalate_new_cluster()
        self._subject.delete(f'/api/v2/cases/{case_identifier}')

        response = self._subject.get(f'/api/v2/alert-clusters/{cluster_identifier}')
        self.assertEqual(200, response.status_code)

    def test_delete_case_should_detach_the_cluster_it_was_escalated_from(self):
        cluster_identifier, case_identifier = self._escalate_new_cluster()
        self._subject.delete(f'/api/v2/cases/{case_identifier}')

        response = self._subject.get(f'/api/v2/alert-clusters/{cluster_identifier}').json()
        self.assertIsNone(response['cluster_case_id'])

    # Same shape of defect on the other end: `cluster_owner_id` kept the
    # owning analyst's account undeletable.
    def test_delete_user_owning_a_cluster_should_return_204(self):
        user = self._subject.create_dummy_user()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.update(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}',
            {'cluster_owner_id': user.get_identifier()}
        )

        response = self._delete_user(user)
        self.assertEqual(204, response.status_code)

    def test_delete_user_should_leave_the_clusters_it_owned_unassigned(self):
        user = self._subject.create_dummy_user()
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.update(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}',
            {'cluster_owner_id': user.get_identifier()}
        )
        self._delete_user(user)

        response = self._subject.get(f'/api/v2/alert-clusters/{cluster["cluster_id"]}').json()
        self.assertIsNone(response['cluster_owner_id'])

    def _new_cluster_with_alerts(self, count):
        """Open a cluster holding `count` new alerts. Returns (cluster identifier, alert identifiers)."""
        alert_identifiers = [
            self._subject.create('/api/v2/alerts', _alert_body()).json()['alert_id'] for _ in range(count)
        ]
        cluster = self._subject.create('/api/v2/alert-clusters', _cluster_body()).json()
        self._subject.create(
            f'/api/v2/alert-clusters/{cluster["cluster_id"]}/alerts',
            {'alert_ids': alert_identifiers}
        )
        return cluster['cluster_id'], alert_identifiers

    def _get_cluster_status(self, cluster_identifier):
        return self._subject.get(f'/api/v2/alert-clusters/{cluster_identifier}').json()['cluster_status_id']

    def test_batch_close_should_return_200(self):
        cluster_identifier, _ = self._new_cluster_with_alerts(1)
        response = self._subject.create('/api/v2/alert-clusters/batch/close',
                                        {'cluster_ids': [cluster_identifier]})
        self.assertEqual(200, response.status_code)

    def test_batch_close_should_dismiss_the_clusters(self):
        first, _ = self._new_cluster_with_alerts(1)
        second, _ = self._new_cluster_with_alerts(1)
        self._subject.create('/api/v2/alert-clusters/batch/close', {'cluster_ids': [first, second]})
        self.assertEqual(_DISMISSED_STATUS_ID, self._get_cluster_status(first))
        self.assertEqual(_DISMISSED_STATUS_ID, self._get_cluster_status(second))

    def test_batch_close_should_close_the_alerts_of_the_clusters(self):
        cluster_identifier, alert_identifiers = self._new_cluster_with_alerts(1)
        self._subject.create('/api/v2/alert-clusters/batch/close', {'cluster_ids': [cluster_identifier]})
        alert = self._subject.get(f'/api/v2/alerts/{alert_identifiers[0]}').json()
        self.assertEqual(_ALERT_CLOSED_STATUS_ID, alert['alert_status_id'])

    def test_batch_close_should_report_unknown_clusters_as_not_found(self):
        response = self._subject.create('/api/v2/alert-clusters/batch/close',
                                        {'cluster_ids': [_IDENTIFIER_FOR_NONEXISTENT_OBJECT]}).json()
        self.assertEqual([_IDENTIFIER_FOR_NONEXISTENT_OBJECT], response['not_found'])

    def test_batch_close_should_skip_escalated_clusters(self):
        cluster_identifier, _ = self._escalate_new_cluster()
        response = self._subject.create('/api/v2/alert-clusters/batch/close',
                                        {'cluster_ids': [cluster_identifier]}).json()
        self.assertEqual([cluster_identifier], response['skipped'])
        self.assertEqual(_ESCALATED_STATUS_ID, self._get_cluster_status(cluster_identifier))

    def test_batch_close_should_return_400_when_cluster_ids_is_missing(self):
        response = self._subject.create('/api/v2/alert-clusters/batch/close', {})
        self.assertEqual(400, response.status_code)

    def test_batch_close_without_permission_should_return_403(self):
        cluster_identifier, _ = self._new_cluster_with_alerts(1)
        user = self._subject.create_dummy_user()
        response = user.create('/api/v2/alert-clusters/batch/close', {'cluster_ids': [cluster_identifier]})
        self.assertEqual(403, response.status_code)

    def test_closing_every_alert_should_close_the_cluster(self):
        cluster_identifier, alert_identifiers = self._new_cluster_with_alerts(2)
        for alert_identifier in alert_identifiers:
            self._subject.update(f'/api/v2/alerts/{alert_identifier}', {'alert_status_id': _ALERT_CLOSED_STATUS_ID})
        self.assertEqual(_DISMISSED_STATUS_ID, self._get_cluster_status(cluster_identifier))

    def test_closing_some_alerts_should_leave_the_cluster_open(self):
        cluster_identifier, alert_identifiers = self._new_cluster_with_alerts(2)
        self._subject.update(f'/api/v2/alerts/{alert_identifiers[0]}', {'alert_status_id': _ALERT_CLOSED_STATUS_ID})
        self.assertEqual(_OPEN_STATUS_ID, self._get_cluster_status(cluster_identifier))
