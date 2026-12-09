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

"""Prompt caching for conversations sent to a model request after request.

A conversation resends its whole history on every request — every step
of a tool loop included — so most of each request is what the model read
on the previous one. Providers keep that part in a prompt cache for a
few minutes and only process the rest (cheaper, and much faster on a
long conversation), as long as the request starts with exactly the same
bytes: same tools, same system prompt, then the history as stored.

* Automatic caching (OpenAI, vLLM, llama.cpp, Ollama, …) needs nothing
  more. Behind a gateway (LiteLLM, a load balancer), the `x-session-id`
  header lets it keep a conversation on the backend that holds its cache.
* Claude caches only what the request marks: `cache_control` breakpoints
  on the system prompt — the tools come before it, so they are covered
  too —, on the newest message, and on the message before the newest
  assistant turn. That one ended the previous request, so it is an exact
  hit however many blocks the turn added since.

The prefix watch tells two kinds of misses apart in the logs: the request
changed its own start (history trimmed, settings or tools changed), or
the provider dropped its cache (idle for a few minutes, evicted, another
backend answered).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any
from typing import Optional
from typing import Sequence


logger = logging.getLogger('iris.chatbot.cache')

SESSION_HEADER = 'x-session-id'
CACHE_CONTROL = {'type': 'ephemeral'}

# Conversations the prefix watch and the run tallies remember, per process.
_MAX_SESSIONS = 300
# Providers don't cache shorter prompts (Claude: 1024 tokens at least),
# so a miss below this is not worth a log line.
_MIN_REPORTED_PROMPT_TOKENS = 1024
# A request that read less than this share of its prompt from the cache
# is logged with the reason.
_MISS_SHARE = 0.5


def prompt_cache_markers_wanted(model: str) -> bool:
    """Whether an OpenAI-compatible request should carry Claude's cache
    breakpoints: Claude served through a gateway (LiteLLM, Bedrock,
    Vertex) caches only what is marked, and the gateway passes the
    markers on. Other models cache on their own and don't know the field.
    """
    name = (model or '').lower()
    return 'claude' in name or 'anthropic' in name


def prompt_cache_breakpoints(messages: Sequence[tuple[str, bool]]) -> list[int]:
    """Indexes of the messages that end a cache breakpoint.

    `messages` holds each message's role and whether it can carry a
    marker. Marked: the newest user / tool message — the cache the next
    request reads — and the one just before the newest assistant turn,
    the newest of the previous request. Never more than two, so with the
    system prompt a request stays within Anthropic's four breakpoints.
    """
    def _nearest(index: int) -> Optional[int]:
        for i in range(index, -1, -1):
            role, markable = messages[i]
            if markable and role in ('user', 'tool'):
                return i
        return None

    marks: list[int] = []
    newest = _nearest(len(messages) - 1)
    if newest is not None:
        marks.append(newest)
    last_assistant = next((i for i in range(len(messages) - 1, -1, -1)
                           if messages[i][0] == 'assistant'), None)
    if last_assistant is not None:
        previous = _nearest(last_assistant - 1)
        if previous is not None and previous not in marks:
            marks.append(previous)
    return sorted(marks)


def prompt_cache_markable(blocks: list[dict[str, Any]]) -> bool:
    return _markable_block(blocks) is not None


def prompt_cache_mark_blocks(blocks: list[dict[str, Any]]) -> Optional[list[dict[str, Any]]]:
    """Copy of Anthropic-shaped `blocks` with a breakpoint on the last
    one that can carry it, or None when none can (Anthropic refuses a
    marker on an empty text block)."""
    index = _markable_block(blocks)
    if index is None:
        return None
    marked = list(blocks)
    marked[index] = {**blocks[index], 'cache_control': dict(CACHE_CONTROL)}
    return marked


def _markable_block(blocks: list[dict[str, Any]]) -> Optional[int]:
    if not isinstance(blocks, list):
        return None
    for i in range(len(blocks) - 1, -1, -1):
        block = blocks[i]
        if not isinstance(block, dict):
            continue
        if block.get('type') == 'text' and not block.get('text'):
            continue
        return i
    return None


# ---- Prefix watch ----------------------------------------------------

@dataclass(frozen=True)
class PromptPrefix:
    """How a request compares with the previous one of its conversation."""
    continued: bool          # False on the first request this process sees
    reason: Optional[str]    # what changed before the previous request's end; None when the prompt only grew
    shared_chars: int        # characters identical to the previous request: what the provider can reuse
    total_chars: int


@dataclass
class _Fingerprint:
    head: str
    messages: list[str]
    sizes: list[int]


@dataclass
class _Tally:
    requests: int = 0
    prompt_tokens: int = 0
    cache_read_tokens: int = 0
    reported: int = 0        # requests whose provider reports cache reads
    changed: int = 0         # misses caused by the request changing its start
    dropped: int = 0         # misses caused by the provider


_last_requests: OrderedDict[str, _Fingerprint] = OrderedDict()
_tallies: OrderedDict[str, _Tally] = OrderedDict()


def prompt_cache_note_request(
    key: str, head: Any, messages: Sequence[Any],
) -> PromptPrefix:
    """Record the request about to be sent for conversation `key` and
    compare it with the previous one. `head` is what the provider reads
    before the messages (model, system prompt, tools)."""
    head_text = _dump(head)
    texts = [_dump(m) for m in messages]
    current = _Fingerprint(_digest(head_text), [_digest(t) for t in texts],
                           [len(t) for t in texts])
    previous = _last_requests.pop(key, None)
    _remember(_last_requests, key, current)

    total = len(head_text) + sum(current.sizes)
    if previous is None:
        return PromptPrefix(False, None, 0, total)
    if previous.head != current.head:
        return PromptPrefix(True, 'the model, system prompt or tools changed', 0, total)
    same = 0
    while (same < len(previous.messages) and same < len(current.messages)
           and previous.messages[same] == current.messages[same]):
        same += 1
    shared = len(head_text) + sum(current.sizes[:same])
    if same >= len(previous.messages):
        return PromptPrefix(True, None, shared, total)
    if same >= len(current.messages):
        reason = (f'the history got shorter ({len(previous.messages)} → '
                  f'{len(current.messages)} messages)')
    else:
        reason = f'message {same + 1}/{len(current.messages)} changed'
    return PromptPrefix(True, reason, shared, total)


def prompt_cache_note_usage(
    key: str,
    prefix: Optional[PromptPrefix],
    *,
    prompt_tokens: Optional[int],
    cache_read_tokens: Optional[int],
) -> None:
    """Account one answered request of conversation `key`. Logs it when
    the provider read most of a prompt again that it could have reused,
    with the reason. `prompt_tokens` is the whole prompt, cached part
    included."""
    if not prompt_tokens:
        return
    tally = _tallies.pop(key, None) or _Tally()
    _remember(_tallies, key, tally)
    tally.requests += 1
    tally.prompt_tokens += prompt_tokens
    if cache_read_tokens is None:
        return
    tally.reported += 1
    tally.cache_read_tokens += cache_read_tokens
    if (prefix is None or not prefix.continued
            or prompt_tokens < _MIN_REPORTED_PROMPT_TOKENS
            or cache_read_tokens >= prompt_tokens * _MISS_SHARE):
        return
    if prefix.reason:
        tally.changed += 1
        cause = f'the request changed before its newest messages: {prefix.reason}'
    else:
        tally.dropped += 1
        cause = ('the provider did not reuse its cache (idle for a few minutes, '
                 'evicted, or another backend answered)')
    logger.info('chatbot: %s read %d of %d prompt tokens again (%d%% from cache, '
                '%d%% of the request unchanged since the previous one): %s',
                key, prompt_tokens - cache_read_tokens, prompt_tokens,
                _percent(cache_read_tokens, prompt_tokens),
                _percent(prefix.shared_chars, prefix.total_chars), cause)


def prompt_cache_note_run_end(key: str) -> None:
    """Log the cache account of the run of conversation `key` that just ended."""
    tally = _tallies.pop(key, None)
    if tally is None or not tally.requests:
        return
    if not tally.reported:
        logger.info('chatbot: %s run: %d request(s), %d prompt tokens, '
                    'no cache accounting from the provider',
                    key, tally.requests, tally.prompt_tokens)
        return
    logger.info('chatbot: %s run: %d request(s), %d prompt tokens, %d from cache (%d%%); '
                'read again because the request changed: %d×, because the provider '
                'dropped its cache: %d×',
                key, tally.requests, tally.prompt_tokens, tally.cache_read_tokens,
                _percent(tally.cache_read_tokens, tally.prompt_tokens),
                tally.changed, tally.dropped)


def _remember(store: OrderedDict, key: str, value: Any) -> None:
    store[key] = value
    while len(store) > _MAX_SESSIONS:
        store.popitem(last=False)


def _dump(value: Any) -> str:
    return json.dumps(value, default=_jsonable, separators=(',', ':'))


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    return str(value)


def _digest(text: str) -> str:
    return hashlib.blake2b(text.encode('utf-8', 'surrogatepass'), digest_size=16).hexdigest()


def _percent(part: int, whole: int) -> int:
    return round(100 * part / whole) if whole else 0
