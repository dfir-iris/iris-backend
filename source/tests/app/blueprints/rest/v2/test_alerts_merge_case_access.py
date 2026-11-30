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

"""Merging an alert into a case needs full access to that case (GHSA-hggj).

Being in the case's customer is not enough: a per-case `deny_all` or
`read_only` restriction must stop the merge, on REST v2 as on MCP. The
view bodies are driven through `inspect.unwrap`, with the case-level gate
and everything it would touch patched at the module boundary. No DB.
"""

import inspect
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from app import app
from app.blueprints.rest.v2.alerts import batch_merge_alerts
from app.blueprints.rest.v2.alerts import merge_alert
from app.blueprints.rest.v2.alerts import unmerge_alert
from app.blueprints.rest.v2.mcp.dispatch import MCPError
from app.blueprints.rest.v2.mcp.tools.alerts import iris_alerts_merge
from app.models.authorization import CaseAccessLevel

_ALERT_IDENTIFIER = 5
_CASE_IDENTIFIER = 11

_ALERTS_MODULE = 'app.blueprints.rest.v2.alerts'
_MCP_MODULE = 'app.blueprints.rest.v2.mcp.tools.alerts'


class _MergeTestCase(TestCase):

    def setUp(self):
        self.case_level = CaseAccessLevel.full_access.value
        alert = SimpleNamespace(alert_id=_ALERT_IDENTIFIER, alert_customer_id=1)
        case = SimpleNamespace(case_id=_CASE_IDENTIFIER, name='case')

        def _case_access(_identifier, levels):
            return self.case_level if any(self.case_level & level.value for level in levels) else None

        for module in (_ALERTS_MODULE, _MCP_MODULE):
            patch(f'{module}.ac_fast_check_current_user_has_case_access', side_effect=_case_access).start()
        patch(f'{_ALERTS_MODULE}.get_alert_by_id', return_value=alert).start()
        patch(f'{_ALERTS_MODULE}.ac_current_user_has_customer_access', return_value=True).start()
        patch(f'{_ALERTS_MODULE}.CaseSchema', return_value=SimpleNamespace(dump=lambda _case: {})).start()
        patch(f'{_ALERTS_MODULE}.AlertSchema', return_value=SimpleNamespace(dump=lambda _alert: {})).start()
        patch(f'{_MCP_MODULE}._get_alert', return_value=alert).start()

        self.merge = patch(f'{_ALERTS_MODULE}.alerts_merge', return_value=case).start()
        self.unmerge = patch(f'{_ALERTS_MODULE}.alerts_unmerge', return_value=(alert, '')).start()
        self.batch_merge = patch(f'{_ALERTS_MODULE}.alerts_batch_merge', return_value=case).start()
        self.mcp_merge = patch(f'{_MCP_MODULE}.alerts_merge', return_value=case).start()

        self.addCleanup(patch.stopall)

    @staticmethod
    def _post(view, body, *args):
        with app.test_request_context('/', method='POST', json=body):
            response = inspect.unwrap(view)(*args)
            return response.status_code, json.loads(response.get_data(as_text=True))


class TestRestMerge(_MergeTestCase):

    def test_full_access_merges(self):
        status, _ = self._post(merge_alert, {'target_case_id': _CASE_IDENTIFIER}, _ALERT_IDENTIFIER)
        self.assertEqual(200, status)
        self.merge.assert_called_once()

    def test_read_only_access_does_not_merge(self):
        self.case_level = CaseAccessLevel.read_only.value
        status, _ = self._post(merge_alert, {'target_case_id': _CASE_IDENTIFIER}, _ALERT_IDENTIFIER)
        self.assertEqual(400, status)
        self.merge.assert_not_called()

    def test_deny_all_does_not_merge(self):
        # deny_all is a non-zero level: a truthiness check on the customer
        # alone would have let this through.
        self.case_level = CaseAccessLevel.deny_all.value
        status, _ = self._post(merge_alert, {'target_case_id': _CASE_IDENTIFIER}, _ALERT_IDENTIFIER)
        self.assertEqual(400, status)
        self.merge.assert_not_called()

    def test_deny_all_does_not_unmerge(self):
        self.case_level = CaseAccessLevel.deny_all.value
        status, _ = self._post(unmerge_alert, {'target_case_id': _CASE_IDENTIFIER}, _ALERT_IDENTIFIER)
        self.assertEqual(400, status)
        self.unmerge.assert_not_called()

    def test_full_access_unmerges(self):
        status, _ = self._post(unmerge_alert, {'target_case_id': _CASE_IDENTIFIER}, _ALERT_IDENTIFIER)
        self.assertEqual(200, status)
        self.unmerge.assert_called_once()

    def test_deny_all_does_not_batch_merge(self):
        self.case_level = CaseAccessLevel.deny_all.value
        status, _ = self._post(batch_merge_alerts, {'target_case_id': _CASE_IDENTIFIER, 'alert_ids': '1,2'})
        self.assertEqual(400, status)
        self.batch_merge.assert_not_called()

    def test_full_access_batch_merges(self):
        status, _ = self._post(batch_merge_alerts, {'target_case_id': _CASE_IDENTIFIER, 'alert_ids': '1,2'})
        self.assertEqual(200, status)
        self.batch_merge.assert_called_once()


class TestMcpMerge(_MergeTestCase):

    _ARGS = {'alert_identifier': _ALERT_IDENTIFIER, 'target_case_id': _CASE_IDENTIFIER}

    def test_full_access_merges(self):
        result = iris_alerts_merge(dict(self._ARGS))
        self.assertEqual(_CASE_IDENTIFIER, result['case_id'])

    def test_deny_all_does_not_merge(self):
        self.case_level = CaseAccessLevel.deny_all.value
        with self.assertRaises(MCPError):
            iris_alerts_merge(dict(self._ARGS))
        self.mcp_merge.assert_not_called()

    def test_read_only_access_does_not_merge(self):
        self.case_level = CaseAccessLevel.read_only.value
        with self.assertRaises(MCPError):
            iris_alerts_merge(dict(self._ARGS))
        self.mcp_merge.assert_not_called()
