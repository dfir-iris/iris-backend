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

"""A deactivated account loses every session it holds (GHSA-2fcw), so its
tokens stop working at once and stay dead if it is reactivated. No DB."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from app.business.users import users_deactivate
from app.business.users import users_update

_USERS_MODULE = 'app.business.users'


class TestUsersDeactivationRevokesSessions(TestCase):

    def setUp(self):
        patch(f'{_USERS_MODULE}.db').start()
        patch(f'{_USERS_MODULE}.track_activity').start()
        self.revoke = patch(f'{_USERS_MODULE}.user_auth_sessions_revoke_all_of_user').start()
        self.addCleanup(patch.stopall)

    def test_deactivate_revokes_every_session(self):
        user = SimpleNamespace(id=7, user='analyst', active=True)
        users_deactivate(user)
        self.assertFalse(user.active)
        self.revoke.assert_called_once_with(7)

    def test_update_to_inactive_revokes_every_session(self):
        user = SimpleNamespace(id=7, user='analyst', active=False)
        with patch(f'{_USERS_MODULE}.update_user', return_value=user):
            users_update(user, None)
        self.revoke.assert_called_once_with(7)

    def test_update_of_an_active_user_keeps_its_sessions(self):
        user = SimpleNamespace(id=7, user='analyst', active=True)
        with patch(f'{_USERS_MODULE}.update_user', return_value=user):
            users_update(user, None)
        self.revoke.assert_not_called()
