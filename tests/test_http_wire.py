"""What `AuditedStreamableHTTP` writes on the wire: UTF-8 as written, as the official MCP SDK writes it.

A host bounds what it reads of an answer by its bytes; a non-ASCII character escaped as `\\uXXXX` takes six bytes
where UTF-8 takes three, so an answer in Japanese grew by about four tenths and was cut at the host's bound.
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
    event = http._sse_event(_frame())
    assert WORDS.encode() in event and b'\\u' not in event
    data = event.decode().split('data: ', 1)[1].strip()
    assert json.loads(data)['result']['content'][0]['text'] == WORDS
    # end def


def test_a_json_answer_carries_non_ascii_as_utf8() -> None:
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {'type': 'http.request', 'body': b'', 'more_body': False}
        # end def

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        # end def

    anyio.run(http._write_json, _frame(), {'type': 'http', 'method': 'POST', 'headers': []}, receive, send)
    body = b''.join(message.get('body', b'') for message in sent if message['type'] == 'http.response.body')
    assert WORDS.encode() in body and b'\\u' not in body
    assert json.loads(body)['result']['content'][0]['text'] == WORDS
    # end def


def test_a_lone_surrogate_is_written_escaped_rather_than_not_at_all() -> None:
    frame = JSONRPCResponse(jsonrpc='2.0', id=1, result={'content': [{'type': 'text', 'text': f'{WORDS}\ud800'}]})
    event = http._sse_event(frame)
    data = event.decode('ascii').split('data: ', 1)[1].strip()
    assert '\\ud800' in data
    assert json.loads(data)['result']['content'][0]['text'] == f'{WORDS}\ud800'
    # end def
