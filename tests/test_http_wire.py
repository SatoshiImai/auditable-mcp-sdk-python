"""What `AuditedStreamableHTTP` writes on the wire: UTF-8 as written, as the official MCP SDK writes it.

Checked on both ways an answer goes out, an SSE event and a JSON answer: Japanese is written as UTF-8, the three
characters a line splitter takes for a line's end stay escaped, and a lone surrogate is escaped alone.
"""

import json
from typing import Any

import anyio
from mcp.types import JSONRPCResponse

from auditable_mcp.mcp import http

WORDS = '査定標準の決定'


def _frame() -> JSONRPCResponse:
    """A response whose result holds non-ASCII text."""
    return JSONRPCResponse(jsonrpc='2.0', id=1, result={'content': [{'type': 'text', 'text': WORDS}]})
    # end def


def test_an_sse_event_carries_non_ascii_as_utf8() -> None:
    """An SSE event carries Japanese as UTF-8 and reads back to the same value."""
    event = http._sse_event(_frame())
    assert WORDS.encode() in event and b'\\u' not in event
    data = event.decode().split('data: ', 1)[1].strip()
    assert json.loads(data)['result']['content'][0]['text'] == WORDS
    # end def


def _json_answer(frame: JSONRPCResponse) -> bytes:
    """The body `_write_json` sends for a frame."""
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        """An empty request body."""
        return {'type': 'http.request', 'body': b'', 'more_body': False}
        # end def

    async def send(message: dict[str, Any]) -> None:
        """Keep what was sent."""
        sent.append(message)
        # end def

    anyio.run(http._write_json, frame, {'type': 'http', 'method': 'POST', 'headers': []}, receive, send)
    return b''.join(message.get('body', b'') for message in sent if message['type'] == 'http.response.body')
    # end def


def test_a_json_answer_carries_non_ascii_as_utf8() -> None:
    """A JSON answer carries Japanese as UTF-8 and reads back to the same value."""
    body = _json_answer(_frame())
    assert WORDS.encode() in body and b'\\u' not in body
    assert json.loads(body)['result']['content'][0]['text'] == WORDS
    # end def


def test_a_json_answer_escapes_a_lone_surrogate_and_the_line_ending_characters_alone() -> None:
    """The JSON answer takes the same care as an SSE event: the odd characters escaped, the Japanese UTF-8."""
    text = f'{WORDS}\u2028\ud800{WORDS}'
    body = _json_answer(JSONRPCResponse(jsonrpc='2.0', id=1, result={'content': [{'type': 'text', 'text': text}]}))
    assert WORDS.encode() in body and b'\\u2028' in body and b'\\ud800' in body
    assert json.loads(body.decode('utf-8'))['result']['content'][0]['text'] == text
    # end def


def test_a_lone_surrogate_is_escaped_alone_and_the_rest_stays_utf8() -> None:
    """A lone surrogate, which has no UTF-8 form, is written as its JSON escape; the Japanese beside it stays UTF-8."""
    frame = JSONRPCResponse(jsonrpc='2.0', id=1, result={'content': [{'type': 'text', 'text': f'{WORDS}\ud800'}]})
    event = http._sse_event(frame)
    assert WORDS.encode() in event and b'\\ud800' in event
    data = event.split(b'data: ', 1)[1].strip().decode('utf-8')
    assert json.loads(data)['result']['content'][0]['text'] == f'{WORDS}\ud800'
    # end def


def test_a_line_separator_stays_escaped_so_no_reader_ends_the_data_line_at_it() -> None:
    """U+0085, U+2028 and U+2029 stay escaped: a reader splitting lines as `str.splitlines` would end the line."""
    text = f'{WORDS}\u2028\u2029\u0085{WORDS}'
    event = http._sse_event(JSONRPCResponse(jsonrpc='2.0', id=1, result={'content': [{'type': 'text', 'text': text}]}))
    written = event.decode('utf-8')
    assert not any(character in written for character in '\u2028\u2029\u0085')
    # The event's own lines, its blank end among them, and no more.
    assert written.splitlines() == written.split('\r\n')[:-1]
    data = event.split(b'data: ', 1)[1].strip().decode('utf-8')
    assert json.loads(data)['result']['content'][0]['text'] == text
    # end def
