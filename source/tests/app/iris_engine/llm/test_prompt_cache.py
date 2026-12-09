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

"""Unit tests for prompt caching: the breakpoints each provider adapter
marks, the session header, the token accounting, and the prefix watch
that explains cache misses in the logs. No network — `requests.post` is
mocked."""

import json
from unittest import TestCase
from unittest.mock import MagicMock
from unittest.mock import patch

from app.iris_engine.llm import prompt_cache
from app.iris_engine.llm.prompt_cache import prompt_cache_breakpoints
from app.iris_engine.llm.prompt_cache import prompt_cache_mark_blocks
from app.iris_engine.llm.prompt_cache import prompt_cache_markers_wanted
from app.iris_engine.llm.prompt_cache import prompt_cache_note_request
from app.iris_engine.llm.prompt_cache import prompt_cache_note_run_end
from app.iris_engine.llm.prompt_cache import prompt_cache_note_usage
from app.iris_engine.llm.providers.anthropic import AnthropicProvider
from app.iris_engine.llm.providers.base import ChatMessage
from app.iris_engine.llm.providers.base import MessageEnd
from app.iris_engine.llm.providers.base import ToolSpec
from app.iris_engine.llm.providers.ollama import OllamaProvider
from app.iris_engine.llm.providers.openai import OpenAIProvider


_CC = {'type': 'ephemeral'}
_TOOLS = [ToolSpec(name='iris_cases_list', description='List cases.', input_schema={'type': 'object'})]


def _text(text):
    return {'type': 'text', 'text': text}


def _tool_use(tool_use_id):
    return {'type': 'tool_use', 'id': tool_use_id, 'name': 'iris_cases_list', 'input': {}}


def _tool_result(tool_use_id):
    return {'type': 'tool_result', 'tool_use_id': tool_use_id, 'content': 'ok'}


def _tool_loop_history():
    """A question, one read tool round trip, then the step being asked."""
    return [
        ChatMessage(role='user', content=[_text('list the cases')]),
        ChatMessage(role='assistant', content=[_text('Looking.'), _tool_use('t1')]),
        ChatMessage(role='tool', content=[_tool_result('t1')]),
    ]


def _response(lines):
    resp = MagicMock()
    resp.status_code = 200
    resp.iter_lines.return_value = iter(lines)
    return resp


def _anthropic_stream(usage):
    return [
        'event: message_start',
        f'data: {json.dumps({"type": "message_start", "message": {"usage": usage}})}',
        '',
        'event: message_delta',
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}',
        '',
        'event: message_stop',
        'data: {"type":"message_stop"}',
        '',
    ]


class TestBreakpoints(TestCase):

    def test_first_request_marks_its_only_message(self):
        self.assertEqual([0], prompt_cache_breakpoints([('user', True)]))

    def test_tool_loop_step_marks_the_newest_message_and_the_previous_request_end(self):
        self.assertEqual([0, 2], prompt_cache_breakpoints(
            [('user', True), ('assistant', True), ('tool', True)]))

    def test_never_marks_an_assistant_message(self):
        self.assertEqual([0], prompt_cache_breakpoints([('user', True), ('assistant', True)]))

    def test_skips_messages_that_cannot_carry_a_marker(self):
        self.assertEqual([0, 2], prompt_cache_breakpoints(
            [('user', True), ('assistant', True), ('user', True), ('tool', False)]))

    def test_marks_at_most_two_messages(self):
        roles = [('user', True), ('assistant', True)] * 10 + [('user', True)]
        self.assertEqual([18, 20], prompt_cache_breakpoints(roles))

    def test_ignores_system_messages(self):
        self.assertEqual([], prompt_cache_breakpoints([('system', True)]))

    def test_empty_history_has_no_breakpoint(self):
        self.assertEqual([], prompt_cache_breakpoints([]))


class TestMarkBlocks(TestCase):

    def test_marks_the_last_block_on_a_copy(self):
        blocks = [_text('a'), _tool_result('t1')]
        marked = prompt_cache_mark_blocks(blocks)
        self.assertEqual(_CC, marked[1]['cache_control'])
        self.assertNotIn('cache_control', marked[0])
        self.assertNotIn('cache_control', blocks[1])

    def test_skips_trailing_empty_text(self):
        marked = prompt_cache_mark_blocks([_tool_result('t1'), _text('')])
        self.assertEqual(_CC, marked[0]['cache_control'])
        self.assertNotIn('cache_control', marked[1])

    def test_returns_none_when_nothing_can_carry_a_marker(self):
        self.assertIsNone(prompt_cache_mark_blocks([_text('')]))
        self.assertIsNone(prompt_cache_mark_blocks([]))

    def test_markers_wanted_only_for_claude(self):
        self.assertTrue(prompt_cache_markers_wanted('anthropic/claude-sonnet-5'))
        self.assertTrue(prompt_cache_markers_wanted('bedrock-Claude-Opus'))
        self.assertFalse(prompt_cache_markers_wanted('gpt-5'))
        self.assertFalse(prompt_cache_markers_wanted(''))


class TestAnthropicRequest(TestCase):

    def _post(self, usage=None, **kwargs):
        provider = AnthropicProvider(api_key='k')
        resp = _response(_anthropic_stream(usage or {'input_tokens': 10}))
        with patch('app.iris_engine.llm.providers.anthropic.requests.post',
                   return_value=resp) as post:
            events = list(provider.stream_completion(
                model='claude-sonnet-5', system='You are Yuki.',
                messages=_tool_loop_history(), tools=_TOOLS, **kwargs))
        return post.call_args.kwargs, events

    def test_session_marks_the_system_prompt_and_two_messages(self):
        call, _ = self._post(session_id='iris-chat-7')
        body = call['json']
        self.assertEqual([{'type': 'text', 'text': 'You are Yuki.', 'cache_control': _CC}], body['system'])
        self.assertEqual(_CC, body['messages'][0]['content'][-1]['cache_control'])
        self.assertEqual(_CC, body['messages'][2]['content'][-1]['cache_control'])
        self.assertNotIn('cache_control', body['messages'][1]['content'][-1])
        self.assertEqual('iris-chat-7', call['headers']['x-session-id'])

    def test_no_session_leaves_the_request_unmarked(self):
        call, _ = self._post()
        self.assertEqual('You are Yuki.', call['json']['system'])
        self.assertNotIn('cache_control', json.dumps(call['json']))
        self.assertNotIn('x-session-id', call['headers'])

    def test_prompt_tokens_count_the_cached_part(self):
        _, events = self._post(usage={'input_tokens': 10, 'cache_read_input_tokens': 900,
                                      'cache_creation_input_tokens': 90},
                               session_id='iris-chat-7')
        end = events[-1]
        self.assertIsInstance(end, MessageEnd)
        self.assertEqual(1000, end.prompt_tokens)
        self.assertEqual(900, end.cache_read_tokens)
        self.assertEqual(90, end.cache_creation_tokens)

    def test_prompt_tokens_unchanged_without_cache_counters(self):
        _, events = self._post(usage={'input_tokens': 10})
        self.assertEqual(10, events[-1].prompt_tokens)
        self.assertIsNone(events[-1].cache_read_tokens)


class TestOpenAIRequest(TestCase):

    def _post(self, model, **kwargs):
        provider = OpenAIProvider(api_key='k', base_url='http://gateway')
        resp = _response([
            'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}',
            'data: {"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":5,'
            '"prompt_tokens_details":{"cached_tokens":900},"cache_creation_input_tokens":90}}',
            'data: [DONE]',
        ])
        with patch('app.iris_engine.llm.providers.openai.requests.post',
                   return_value=resp) as post:
            events = list(provider.stream_completion(
                model=model, system='You are Yuki.',
                messages=_tool_loop_history(), tools=_TOOLS, **kwargs))
        return post.call_args.kwargs, events

    def test_claude_behind_a_gateway_gets_breakpoints(self):
        call, _ = self._post('anthropic/claude-sonnet-5', session_id='iris-chat-7')
        wire = call['json']['messages']
        self.assertEqual(['system', 'user', 'assistant', 'tool'], [m['role'] for m in wire])
        self.assertEqual([{'type': 'text', 'text': 'You are Yuki.', 'cache_control': _CC}],
                         wire[0]['content'])
        self.assertEqual([{'type': 'text', 'text': 'list the cases', 'cache_control': _CC}],
                         wire[1]['content'])
        self.assertEqual([{'type': 'text', 'text': 'ok', 'cache_control': _CC}], wire[3]['content'])
        self.assertEqual('t1', wire[3]['tool_call_id'])
        self.assertEqual('Looking.', wire[2]['content'])
        self.assertEqual('iris-chat-7', call['headers']['x-session-id'])

    def test_other_models_get_the_header_only(self):
        call, _ = self._post('gpt-5', session_id='iris-chat-7')
        self.assertNotIn('cache_control', json.dumps(call['json']))
        self.assertEqual('You are Yuki.', call['json']['messages'][0]['content'])
        self.assertEqual('iris-chat-7', call['headers']['x-session-id'])

    def test_no_session_leaves_claude_unmarked(self):
        call, _ = self._post('anthropic/claude-sonnet-5')
        self.assertNotIn('cache_control', json.dumps(call['json']))
        self.assertNotIn('x-session-id', call['headers'])

    def test_reads_the_cache_counters(self):
        _, events = self._post('gpt-5')
        self.assertEqual(1000, events[-1].prompt_tokens)
        self.assertEqual(900, events[-1].cache_read_tokens)
        self.assertEqual(90, events[-1].cache_creation_tokens)


class TestOllamaRequest(TestCase):

    def _headers(self, **kwargs):
        provider = OllamaProvider()
        resp = _response(['{"message":{"content":"hi"},"done":true,"done_reason":"stop"}'])
        with patch('app.iris_engine.llm.providers.ollama.requests.post',
                   return_value=resp) as post:
            list(provider.stream_completion(model='llama3.1', system='s',
                                            messages=_tool_loop_history(), tools=[], **kwargs))
        return post.call_args.kwargs['headers']

    def test_session_header(self):
        self.assertEqual('iris-chat-7', self._headers(session_id='iris-chat-7')['x-session-id'])
        self.assertNotIn('x-session-id', self._headers())


class TestPrefixWatch(TestCase):

    def setUp(self):
        prompt_cache._last_requests.clear()
        prompt_cache._tallies.clear()

    def _messages(self, count):
        return [{'role': 'user' if i % 2 == 0 else 'assistant', 'content': [_text(f'm{i}')]}
                for i in range(count)]

    def test_first_request_is_not_a_continuation(self):
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(1))
        self.assertFalse(prefix.continued)

    def test_a_grown_history_continues_the_previous_request(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(3))
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(5))
        self.assertTrue(prefix.continued)
        self.assertIsNone(prefix.reason)
        self.assertLess(prefix.shared_chars, prefix.total_chars)

    def test_a_changed_message_is_named(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(3))
        changed = self._messages(4)
        changed[1] = {'role': 'assistant', 'content': [_text('edited')]}
        prefix = prompt_cache_note_request('c', {'model': 'm'}, changed)
        self.assertEqual('message 2/4 changed', prefix.reason)

    def test_a_trimmed_history_is_named(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(6))
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(6)[2:])
        self.assertEqual('message 1/4 changed', prefix.reason)
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(6))
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(4))
        self.assertEqual('the history got shorter (6 → 4 messages)', prefix.reason)

    def test_changed_tools_are_named(self):
        prompt_cache_note_request('c', {'model': 'm', 'tools': _TOOLS}, self._messages(1))
        prefix = prompt_cache_note_request('c', {'model': 'm', 'tools': []}, self._messages(1))
        self.assertEqual('the model, system prompt or tools changed', prefix.reason)
        self.assertEqual(0, prefix.shared_chars)

    def test_conversations_are_watched_apart(self):
        prompt_cache_note_request('a', {'model': 'm'}, self._messages(3))
        self.assertFalse(prompt_cache_note_request('b', {'model': 'm'}, self._messages(3)).continued)

    def test_a_provider_miss_on_a_grown_history_is_logged(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(3))
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(5))
        with self.assertLogs('iris.chatbot.cache', level='INFO') as logs:
            prompt_cache_note_usage('c', prefix, prompt_tokens=5000, cache_read_tokens=0)
        self.assertIn('the provider did not reuse its cache', logs.output[0])
        self.assertIn(f'{round(100 * prefix.shared_chars / prefix.total_chars)}% of the request unchanged',
                      logs.output[0])

    def test_a_miss_caused_by_the_request_is_logged_with_its_reason(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(6))
        prefix = prompt_cache_note_request('c', {'model': 'm'}, self._messages(6)[2:])
        with self.assertLogs('iris.chatbot.cache', level='INFO') as logs:
            prompt_cache_note_usage('c', prefix, prompt_tokens=5000, cache_read_tokens=100)
        self.assertIn('message 1/4 changed', logs.output[0])

    def test_hits_small_prompts_and_first_requests_are_not_logged(self):
        prompt_cache_note_request('c', {'model': 'm'}, self._messages(3))
        first = prompt_cache_note_request('d', {'model': 'm'}, self._messages(3))
        grown = prompt_cache_note_request('c', {'model': 'm'}, self._messages(5))
        with self.assertNoLogs('iris.chatbot.cache', level='INFO'):
            prompt_cache_note_usage('c', grown, prompt_tokens=5000, cache_read_tokens=4800)
            prompt_cache_note_usage('c', grown, prompt_tokens=500, cache_read_tokens=0)
            prompt_cache_note_usage('d', first, prompt_tokens=5000, cache_read_tokens=0)
            prompt_cache_note_usage('c', grown, prompt_tokens=5000, cache_read_tokens=None)

    def test_run_end_sums_up_the_run_once(self):
        prompt_cache_note_usage('c', None, prompt_tokens=4000, cache_read_tokens=0)
        prompt_cache_note_usage('c', None, prompt_tokens=6000, cache_read_tokens=5000)
        with self.assertLogs('iris.chatbot.cache', level='INFO') as logs:
            prompt_cache_note_run_end('c')
        self.assertIn('2 request(s), 10000 prompt tokens, 5000 from cache (50%)', logs.output[0])
        with self.assertNoLogs('iris.chatbot.cache', level='INFO'):
            prompt_cache_note_run_end('c')

    def test_run_end_without_cache_accounting(self):
        prompt_cache_note_usage('c', None, prompt_tokens=4000, cache_read_tokens=None)
        with self.assertLogs('iris.chatbot.cache', level='INFO') as logs:
            prompt_cache_note_run_end('c')
        self.assertIn('no cache accounting from the provider', logs.output[0])

    def test_memory_is_bounded(self):
        with patch.object(prompt_cache, '_MAX_SESSIONS', 3):
            for key in 'abcde':
                prompt_cache_note_request(key, {}, [])
                prompt_cache_note_usage(key, None, prompt_tokens=1, cache_read_tokens=None)
        self.assertEqual(['c', 'd', 'e'], list(prompt_cache._last_requests))
        self.assertEqual(['c', 'd', 'e'], list(prompt_cache._tallies))
