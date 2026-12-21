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

"""`ac_socket_requires` reads the case off the event payload's channel.
A payload it cannot read is refused rather than raised on: python-socketio
hands a disconnect handler the disconnect reason, a string, and a client
can send anything."""

from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app import app
from app.blueprints.access_controls import ac_socket_requires
from app.blueprints.socket_io_event_handlers import case_notes_event_handlers
from app.models.authorization import CaseAccessLevel

_ACCESS_CONTROLS = 'app.blueprints.access_controls'


class TestSocketRequires(TestCase):

    def setUp(self):
        context = app.test_request_context()
        context.push()
        self.addCleanup(context.pop)

        patch(f'{_ACCESS_CONTROLS}.is_user_authenticated', return_value=True).start()
        patch(f'{_ACCESS_CONTROLS}.iris_current_user', MagicMock(id=7)).start()
        self.has_access = patch(f'{_ACCESS_CONTROLS}.ac_fast_check_user_has_case_access', return_value=True).start()
        self.denied = patch(f'{_ACCESS_CONTROLS}._ac_return_access_denied', return_value='denied').start()
        self.addCleanup(patch.stopall)

        self.handler = MagicMock(return_value='handled')
        self.guarded = ac_socket_requires(CaseAccessLevel.full_access)(self.handler)

    def _assert_refused(self, *args):
        self.assertEqual('denied', self.guarded(*args))
        self.denied.assert_called_once_with(caseid=0)
        self.has_access.assert_not_called()
        self.handler.assert_not_called()

    def test_disconnect_reason_is_refused(self):
        self._assert_refused('transport close')

    def test_missing_payload_is_refused(self):
        self._assert_refused()

    def test_payload_without_a_channel_is_refused(self):
        self._assert_refused({'note_id': 3})

    def test_channel_that_is_not_a_string_is_refused(self):
        self._assert_refused({'channel': 12})

    def test_channel_without_a_case_number_is_refused(self):
        self._assert_refused({'channel': 'case-notes'})

    def test_case_channel_is_checked_against_that_case(self):
        payload = {'channel': 'case-12-notes'}

        self.assertEqual('handled', self.guarded(payload))

        self.has_access.assert_called_once_with(7, 12, (CaseAccessLevel.full_access,))
        self.handler.assert_called_once_with(payload)

    def test_case_without_access_is_refused(self):
        self.has_access.return_value = False

        self.assertEqual('denied', self.guarded({'channel': 'case-12'}))

        self.denied.assert_called_once_with(caseid=12)
        self.handler.assert_not_called()


class TestNotesEventHandlers(TestCase):

    def test_disconnect_does_not_go_through_the_case_access_check(self):
        # A disconnect carries no channel, so a handler behind
        # `ac_socket_requires` would be refused on every one of them.
        with patch.object(case_notes_event_handlers, 'socket_io') as socket_io:
            case_notes_event_handlers.register_notes_event_handlers()

        events = [registration.args[0] for registration in socket_io.on_event.call_args_list]
        self.assertIn('join-notes', events)
        self.assertNotIn('disconnect', events)
