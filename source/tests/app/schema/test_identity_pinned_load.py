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

"""`IdentityPinnedLoadMixin` must keep a load on the row being written.

A body carrying another row's primary key, a different case foreign key,
or a nested relationship payload must never reach marshmallow-sqlalchemy,
which would fetch and modify the rows they name.
"""

from types import SimpleNamespace
from unittest import TestCase

from app import app
from app.schema.marshables import CaseTaskSchema
from app.schema.marshables import CommentSchema
from app.schema.marshables import IocSchema

_OWN_ID = 7
_OWN_CASE = 1
_FOREIGN_ID = 999
_FOREIGN_CASE = 2


class TestIdentityPinnedLoad(TestCase):

    def setUp(self):
        context = app.app_context()
        context.push()
        self.addCleanup(context.pop)

    def test_create_drops_the_primary_key(self):
        data = CaseTaskSchema()._pin_identity({'id': _FOREIGN_ID, 'task_title': 'x'}, None)
        self.assertNotIn('id', data)
        self.assertEqual('x', data['task_title'])

    def test_update_pins_the_primary_key_and_case(self):
        task = SimpleNamespace(id=_OWN_ID, task_case_id=_OWN_CASE)
        data = CaseTaskSchema()._pin_identity({'id': _FOREIGN_ID, 'task_case_id': _FOREIGN_CASE}, task)
        self.assertEqual(_OWN_ID, data['id'])
        self.assertEqual(_OWN_CASE, data['task_case_id'])

    def test_nested_relationships_are_never_loaded(self):
        data = CaseTaskSchema()._pin_identity({'case': {'case_id': _FOREIGN_CASE, 'name': 'pwned'},
                                               'status': {'id': 1, 'status_name': 'pwned'}}, None)
        self.assertNotIn('case', data)
        self.assertNotIn('status', data)

    def test_comment_user_is_never_loaded(self):
        comment = SimpleNamespace(comment_id=_OWN_ID, comment_case_id=_OWN_CASE)
        data = CommentSchema()._pin_identity({'user': {'id': 1, 'name': 'admin'},
                                              'comment_case_id': _FOREIGN_CASE}, comment)
        self.assertNotIn('user', data)
        self.assertEqual(_OWN_CASE, data['comment_case_id'])

    def test_ioc_create_drops_the_primary_key(self):
        data = IocSchema()._pin_identity({'ioc_id': _FOREIGN_ID, 'ioc_value': '1.1.1.1'}, None)
        self.assertNotIn('ioc_id', data)

    def test_the_caller_payload_is_not_mutated(self):
        payload = {'id': _FOREIGN_ID}
        CaseTaskSchema()._pin_identity(payload, None)
        self.assertEqual({'id': _FOREIGN_ID}, payload)
