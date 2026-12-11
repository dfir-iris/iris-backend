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

"""Unit tests for the history window sent to the model and the
prompt-cache wiring of the chat loop: the window keeps the start of the
prompt stable so the provider can serve it from its cache, never starts
on a tool_result, and every request names its conversation. The
business layer is mocked."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app.blueprints.rest.v2.case_chat import loop
from app.iris_engine.llm import prompt_cache
from app.iris_engine.llm.providers.base import MessageEnd
from app.iris_engine.llm.providers.base import TextDelta


_LOOP = 'app.blueprints.rest.v2.case_chat.loop'


def _turn(tool_round_trips):
    """Roles of one user turn: the question, the read tool round trips
    the model asked for, then its answer."""
    return ['user'] + ['assistant', 'tool'] * tool_round_trips + ['assistant']


def _conversation_roles():
    roles = []
    for i in range(60):
        roles += _turn(i % 4)
    return roles


def _row(role, index):
    tool_use_id = f't{index - 1}' if role == 'tool' else f't{index}'
    if role == 'user':
        content = [{'type': 'text', 'text': f'question {index}'}]
    elif role == 'tool':
        content = [{'type': 'tool_result', 'tool_use_id': tool_use_id, 'content': 'ok'}]
    else:
        content = [{'type': 'tool_use', 'id': tool_use_id, 'name': 'iris_cases_list', 'input': {}}]
    return SimpleNamespace(role=role, content=content)


def _cfg(max_turns):
    return SimpleNamespace(max_turns_per_conversation=max_turns, redact_ips=False,
                           redact_emails=False, redact_hashes=False)


class TestHistoryStart(TestCase):

    def test_short_history_goes_whole(self):
        self.assertEqual(0, loop._history_start(_turn(2) * 3, 100))

    def test_start_only_moves_when_the_window_is_full(self):
        roles = _conversation_roles()
        starts = [loop._history_start(roles[:n], 100) for n in range(1, len(roles) + 1)]
        moves = sum(1 for before, after in zip(starts, starts[1:]) if after != before)
        # A sliding window would move on nearly every message.
        self.assertLessEqual(moves, len(roles) // 40)
        self.assertEqual(starts, sorted(starts))

    def test_start_is_always_a_user_turn_and_the_window_fits(self):
        roles = _conversation_roles()
        for n in range(1, len(roles) + 1):
            start = loop._history_start(roles[:n], 100)
            self.assertEqual('user', roles[start])
            self.assertLessEqual(n - start, 100)

    def test_drops_down_to_about_half_the_window(self):
        roles = _turn(0) * 51
        self.assertEqual(52, loop._history_start(roles, 100))

    def test_keeps_a_turn_longer_than_the_window_whole(self):
        roles = _turn(0) + _turn(20)
        self.assertEqual(2, loop._history_start(roles, 8))


class TestLoadHistoryWindow(TestCase):

    def _load(self, roles, max_turns):
        biz = MagicMock()
        biz.list_messages.return_value = [_row(role, i) for i, role in enumerate(roles)]
        biz.get_attachments_by_id.return_value = {}
        with patch(f'{_LOOP}.case_chat_biz', biz):
            return loop._load_history(SimpleNamespace(id=7), _cfg(max_turns))

    def test_window_never_starts_on_an_orphan_tool_result(self):
        # Regression: `rows[-8:]` over these ten messages started on the
        # tool_result at index 2, whose tool_use was cut off, and
        # Anthropic refused every request of the conversation.
        roles = _turn(1) + ['user', 'assistant', 'tool', 'assistant', 'tool', 'assistant']
        history = self._load(roles, max_turns=2)
        self.assertEqual('user', history[0].role)
        tool_uses = {b['id'] for m in history for b in m.content if b['type'] == 'tool_use'}
        for message in history:
            for block in message.content:
                if block['type'] == 'tool_result':
                    self.assertIn(block['tool_use_id'], tool_uses)


class TestPromptCacheWiring(TestCase):

    def setUp(self):
        prompt_cache._last_requests.clear()
        prompt_cache._tallies.clear()

    def test_requests_name_their_conversation_and_runs_log_a_summary(self):
        provider = MagicMock()
        provider.stream_completion.return_value = iter([
            TextDelta(text='hi'),
            MessageEnd(stop_reason='end_turn', prompt_tokens=3000, completion_tokens=5,
                       cache_read_tokens=2800),
        ])
        conversation = SimpleNamespace(id=7, user_id=3, case_id=None, war_room_id=None)
        run = MagicMock()
        run.interrupted = False
        run.check.return_value = False
        biz = MagicMock()
        with patch(f'{_LOOP}.case_chat_biz', biz), \
                patch(f'{_LOOP}._finalise_turn', return_value=loop._TurnResult(terminated=True)):
            loop._consume_stream(provider=provider, model='claude-sonnet-5', system='s',
                                 history=[], tools=[], conversation=conversation,
                                 audit_row=MagicMock(), run=run, emit=MagicMock())
        self.assertEqual('iris-chat-7', provider.stream_completion.call_args.kwargs['session_id'])
        with self.assertLogs('iris.chatbot.cache', level='INFO') as logs:
            prompt_cache.prompt_cache_note_run_end('iris-chat-7')
        self.assertIn('2800 from cache (93%)', logs.output[0])
