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

"""War-room scope routes working without any case: the IOCs the room
holds itself and the registry assets created from the room for a
customer. The permission decorator is unwrapped, access helpers and
business functions are patched: no database."""

import inspect
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from app import app
from app.blueprints.rest.v2.war_rooms import scope as scope_routes
from app.models.errors import BusinessProcessingError
from app.models.errors import ObjectNotFoundError


_ROUTES = 'app.blueprints.rest.v2.war_rooms.scope'


def _call(view, body, *args):
    with app.test_request_context(json=body):
        return inspect.unwrap(view)(*args)


class _RouteTest(TestCase):

    def setUp(self):
        patches = [
            patch(f'{_ROUTES}.require_war_room_write', return_value=None),
            patch(f'{_ROUTES}.iris_current_user', SimpleNamespace(id=5)),
            patch(f'{_ROUTES}._readable_case_ids', return_value=[1, 2]),
            patch(f'{_ROUTES}._writable_case_ids', return_value=[2]),
            patch(f'{_ROUTES}._registry_scope', return_value='scope'),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class TestRoomIocRoutes(_RouteTest):

    def test_create_answers_201_then_200_when_the_room_already_holds_it(self):
        ioc = {'ioc_value': 'evil.com', 'ioc_type_id': 1}
        for status, code in (('created', 201), ('exists', 200)):
            with patch(f'{_ROUTES}.war_room_scope_create_room_ioc',
                       return_value={'status': status, 'room_ioc': {}}) as create:
                response = _call(scope_routes.create_scope_room_ioc, {'ioc': ioc}, 3)
            self.assertEqual(code, response.status_code)
            create.assert_called_once_with(3, 5, ioc)

    def test_create_needs_write_access_to_the_room(self):
        with patch(f'{_ROUTES}.require_war_room_write', return_value='denied'), \
                patch(f'{_ROUTES}.war_room_scope_create_room_ioc') as create:
            self.assertEqual('denied', _call(scope_routes.create_scope_room_ioc, {'ioc': {}}, 3))
        create.assert_not_called()

    def test_update_of_an_unknown_room_ioc_is_404(self):
        with patch(f'{_ROUTES}.war_room_scope_update_room_ioc', side_effect=ObjectNotFoundError()):
            response = _call(scope_routes.update_scope_room_ioc, {'ioc': {'ioc_value': 'x'}}, 3, 4)
        self.assertEqual(404, response.status_code)

    def test_update_refusal_is_400(self):
        with patch(f'{_ROUTES}.war_room_scope_update_room_ioc', side_effect=BusinessProcessingError('nope')):
            response = _call(scope_routes.update_scope_room_ioc, {'ioc': {}}, 3, 4)
        self.assertEqual(400, response.status_code)

    def test_push_targets_only_the_writable_cases(self):
        with patch(f'{_ROUTES}.war_room_scope_push_room_iocs', return_value={'results': []}) as push:
            _call(scope_routes.push_scope_room_iocs, {'room_ioc_ids': [4], 'case_ids': [1, 2]}, 3)
        self.assertEqual((3, [4], [1, 2], [2]), (push.call_args.args[0], *push.call_args.args[2:]))


class TestRegistryAssetCreateRoute(_RouteTest):

    _BODY = {'customer_id': 6, 'asset': {'asset_name': 'fw-02', 'asset_type_id': 2}}

    def _create(self, body, permission=True, customer_access=True, **business):
        with patch(f'{_ROUTES}.ac_current_user_has_permission', return_value=permission), \
                patch(f'{_ROUTES}.ac_current_user_has_customer_access', return_value=customer_access) as member, \
                patch(f'{_ROUTES}.war_room_managed_assets_create', **business) as create:
            response = _call(scope_routes.create_scope_registry_asset, body, 3)
        return response, member, create

    def test_customer_id_must_be_an_integer(self):
        for customer_id in ('6', True, None):
            response, member, create = self._create({**self._BODY, 'customer_id': customer_id})
            self.assertEqual(400, response.status_code)
            member.assert_not_called()
            create.assert_not_called()

    def test_caller_outside_the_customer_is_refused(self):
        response, member, create = self._create(self._BODY, customer_access=False)
        self.assertEqual(403, response.status_code)
        member.assert_called_once_with(6)
        create.assert_not_called()

    def test_caller_without_registry_read_is_refused(self):
        response, _, create = self._create(self._BODY, permission=False)
        self.assertEqual(403, response.status_code)
        create.assert_not_called()

    def test_created_is_201_and_reused_is_200(self):
        for asset, attachment, code in (('created', 'created', 201), ('existing', 'created', 201),
                                        ('existing', 'existing', 200)):
            response, _, create = self._create(self._BODY, return_value={'asset': asset, 'attachment': attachment})
            self.assertEqual(code, response.status_code)
        self.assertEqual((3, self._BODY), create.call_args.args[:2])
        self.assertEqual(('scope', [1, 2]), create.call_args.args[3:])

    def test_refusal_keeps_the_validation_details(self):
        error = BusinessProcessingError('Data error', data={'name': ['Missing data']})
        response, _, _ = self._create(self._BODY, side_effect=error)
        self.assertEqual(400, response.status_code)
        self.assertEqual({'name': ['Missing data']}, response.get_json()['data'])
