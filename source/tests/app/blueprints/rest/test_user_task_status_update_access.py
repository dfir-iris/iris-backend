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

"""`/user/tasks/status/update` takes its case from the body, so it must
check access on that case itself (GHSA-fxg9). No DB: the gate refuses
before any query is made."""

import inspect
from unittest import TestCase
from unittest.mock import patch

from app import app
from app.blueprints.rest.dashboard_routes import utask_statusupdate
from app.models.authorization import CaseAccessLevel

_DASHBOARD_MODULE = 'app.blueprints.rest.dashboard_routes'
_CASE_IDENTIFIER = 11
_OTHER_CASE_IDENTIFIER = 42


class TestUserTaskStatusUpdateAccess(TestCase):

    def setUp(self):
        self.case_access = patch(f'{_DASHBOARD_MODULE}.ac_fast_check_current_user_has_case_access',
                                 return_value=None).start()
        self.denied = patch(f'{_DASHBOARD_MODULE}.ac_api_return_access_denied',
                            side_effect=lambda **_kwargs: app.response_class(status=403)).start()
        self.tasks = patch(f'{_DASHBOARD_MODULE}.CaseTasks').start()
        self.addCleanup(patch.stopall)

    def _post(self, body):
        with app.test_request_context('/user/tasks/status/update', method='POST', json=body):
            return inspect.unwrap(utask_statusupdate)(_CASE_IDENTIFIER)

    def test_the_case_named_in_the_body_is_checked(self):
        response = self._post({'case_id': _OTHER_CASE_IDENTIFIER, 'task_id': 1, 'task_status_id': 2})
        self.assertEqual(403, response.status_code)
        self.case_access.assert_called_once_with(_OTHER_CASE_IDENTIFIER, [CaseAccessLevel.full_access])
        self.tasks.query.filter.assert_not_called()

    def test_without_a_body_case_the_resolved_case_is_checked(self):
        response = self._post({'task_id': 1, 'task_status_id': 2})
        self.assertEqual(403, response.status_code)
        self.case_access.assert_called_once_with(_CASE_IDENTIFIER, [CaseAccessLevel.full_access])
