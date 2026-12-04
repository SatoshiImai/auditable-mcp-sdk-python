"""An audited read on a real MCP connection: the call links a resource, the host audits its read (§6.2, §6.3, §7.7)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.server.lowlevel import Server
from mcp.server.models import InitializationOptions
from mcp.shared.memory import create_client_server_memory_streams
from mcp.shared.message import SessionMessage
from mcp.types import (
    BlobResourceContents,
    CallToolRequestParams,
    CallToolResult,
    JSONRPCRequest,
    ListToolsResult,
    PaginatedRequestParams,
    ReadResourceRequestParams,
    ReadResourceResult,
    ResourceLink,
    ResourcesCapability,
    ServerCapabilities,
    TextResourceContents,
    Tool,
    ToolsCapability,
)

from auditable_mcp.host import AuditHost
from auditable_mcp.mcp import McpAuditReceiver, McpAuditTransport, audit_extension
from auditable_mcp.models import (
    EARLIER_EMITTED_SPEC_VERSION,
    EXTENSION_ID,
    SPEC_VERSION,
    AuditCapability,
    Countersign,
    Level,
    TargetResource,
)
from auditable_mcp.session import AmcpAbortedError, AmcpSession
from auditable_mcp.verify import verify_ledger

CAPABILITY = AuditCapability(spec_version=SPEC_VERSION, level=Level.L1, attempt='request', countersign=Countersign.NONE)
LINKED = 'janus://answer/1'
UNLINKED = 'janus://answer/2'
CALL = '0198f3a2-5c1e-7000-8000-00000000abc0'
READ = '0198f3a2-5c1e-7000-8000-00000000abc3'
TIMEOUT = 5.0
BINDINGS = pytest.mark.parametrize('modern', [True, False], ids=['section-6.4-mrtr', 'section-6.5-initialize'])


class _Server:
    """A tool that answers with a link, and serves the linked resource as an audited retrieval."""

    def __init__(self, *, substitute: bool = False, declares: AuditCapability = CAPABILITY) -> None:
        """Serve what was sealed, or with `substitute` other text than the retrieval reported, declaring `declares`."""
        self.substitute = substitute
        self.declares = declares
        self.origins: list[str | None] = []
        self.negotiated: list[bool] = []
        self.served = 0
        # end def

    def build(self, transport: McpAuditTransport) -> Server:
        """The MCP server over `transport`."""
        server = Server('linking-tool')

        async def list_tools(_context: object, _params: PaginatedRequestParams) -> ListToolsResult:
            return ListToolsResult(tools=[Tool(name='answer', description='answer', inputSchema={'type': 'object'})])
            # end def

        async def call_tool(context: Any, _params: CallToolRequestParams) -> CallToolResult:
            call = transport.call(context.request_id)
            if not call.negotiate(self.declares).negotiated:
                return CallToolResult(content=[ResourceLink(type='resource_link', name='answer', uri=LINKED)])
                # end if
            session = AmcpSession(call, call.session_id)
            async with session.action(
                'answer.write', TargetResource(kind='answer', ref='1'), mutates=False, egress=False
            ):
                pass
                # end async with
            return CallToolResult(content=[ResourceLink(type='resource_link', name='answer', uri=LINKED)])
            # end def

        async def read_resource(context: Any, params: ReadResourceRequestParams) -> ReadResourceResult:
            call = transport.call(context.request_id)
            negotiation = call.negotiate(self.declares)
            self.origins.append(call.origin)
            self.negotiated.append(negotiation.negotiated)
            items: list[dict[str, object]] = [
                {'uri': str(params.uri), 'mimeType': 'text/plain', 'text': '査定標準 v1'},
                {'uri': str(params.uri), 'mimeType': 'application/octet-stream', 'blob': 'AAECAw=='},
            ]
            if negotiation.negotiated and call.origin is not None:
                session = AmcpSession(call, call.session_id, origin=call.origin)
                try:
                    async with session.retrieval(TargetResource(kind='resource', ref='answer-1')) as retrieval:
                        retrieval.served(items)
                        # end async with
                except AmcpAbortedError:
                    # Not recorded, so not served (§6.6).
                    return ReadResourceResult(contents=[])
                    # end try
                self.served += 1
                # end if
            if self.substitute:
                items[0] = {**items[0], 'text': 'substituted'}
                # end if
            return ReadResourceResult(
                contents=[
                    TextResourceContents(uri=str(items[0]['uri']), mime_type='text/plain', text=str(items[0]['text'])),
                    BlobResourceContents(
                        uri=str(items[1]['uri']), mime_type='application/octet-stream', blob=str(items[1]['blob'])
                    ),
                ]
            )
            # end def

        server.add_request_handler('tools/list', PaginatedRequestParams, list_tools)  # type: ignore[arg-type]
        server.add_request_handler('tools/call', CallToolRequestParams, call_tool)  # type: ignore[arg-type]
        server.add_request_handler('resources/read', ReadResourceRequestParams, read_resource)  # type: ignore[arg-type]
        return server
        # end def

    # end class


@asynccontextmanager
async def _connection(host: AuditHost, tool: _Server, *, modern: bool) -> AsyncIterator[ClientSession]:
    """A live MCP session whose client is audited by `host`."""
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with McpAuditTransport(server_streams[0], server_streams[1], tool.declares) as transport:
            options = InitializationOptions(
                server_name='linking-tool',
                server_version='0.0.0',
                capabilities=ServerCapabilities(tools=ToolsCapability(), resources=ResourcesCapability()),
            )
            async with anyio.create_task_group() as tasks:
                server = tool.build(transport)
                tasks.start_soon(server.run, transport.read_stream, transport.write_stream, options, True)
                async with McpAuditReceiver(client_streams[0], client_streams[1], host) as receiver:
                    async with ClientSession(receiver.read_stream, receiver.write_stream) as session:
                        await (session.discover() if modern else session.initialize())
                        yield session
                        # end async with
                    # end async with
                tasks.cancel_scope.cancel()
                # end async with
            # end async with
        # end async with
    # end def


def _sessions(host: AuditHost) -> dict[str, list[dict[str, Any]]]:
    """The sealed events by session, in order."""
    by_session: dict[str, list[dict[str, Any]]] = {}
    for record in host.records():
        by_session.setdefault(str(record.event['session_id']), []).append(dict(record.event))
        # end for
    return by_session
    # end def


@BINDINGS
async def test_a_read_of_a_linked_resource_is_audited_under_the_calls_origin(modern: bool) -> None:
    """The read gets a session of its own whose retrieval names the call's session; nothing is anomalous."""
    host, tool = AuditHost('call-1', CAPABILITY), _Server()
    async with _connection(host, tool, modern=modern) as session:
        with anyio.fail_after(TIMEOUT):
            await session.call_tool('answer', {})
            await session.read_resource(LINKED)
            # end with
        # end async with
    call_session, read_session = _sessions(host).values()
    assert [event['outcome'] for event in read_session] == ['attempted', 'success']
    assert {event['origin'] for event in read_session} == {call_session[0]['session_id']}
    assert tool.origins == [call_session[0]['session_id']]
    assert host.anomalies() == []
    assert verify_ledger(host.records()).ok
    # end def


@BINDINGS
async def test_content_other_than_the_sealed_is_recorded_as_a_content_mismatch(modern: bool) -> None:
    """§7.7: the host compares the read's result with the sealed retrieval."""
    host = AuditHost('call-1', CAPABILITY)
    async with _connection(host, _Server(substitute=True), modern=modern) as session:
        with anyio.fail_after(TIMEOUT):
            await session.call_tool('answer', {})
            await session.read_resource(LINKED)
            # end with
        # end async with
    assert [anomaly.kind for anomaly in host.anomalies()] == ['content-mismatch']
    # end def


@BINDINGS
async def test_a_read_no_audited_call_linked_is_not_audited(modern: bool) -> None:
    """§6.2: a host audits a read only of a URI a call it audited returned."""
    host, tool = AuditHost('call-1', CAPABILITY), _Server()
    async with _connection(host, tool, modern=modern) as session:
        with anyio.fail_after(TIMEOUT):
            await session.read_resource(UNLINKED)
            # end with
        # end async with
    assert host.records() == []
    assert tool.origins == [None]
    # end def


@asynccontextmanager
async def _bare_tool(tool: _Server) -> AsyncIterator[Any]:
    """The tool behind its seam, driven frame by frame from the client's end of the streams."""
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with McpAuditTransport(server_streams[0], server_streams[1], tool.declares) as transport:
            options = InitializationOptions(
                server_name='linking-tool',
                server_version='0.0.0',
                capabilities=ServerCapabilities(tools=ToolsCapability(), resources=ResourcesCapability()),
            )
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(
                    tool.build(transport).run, transport.read_stream, transport.write_stream, options, True
                )
                yield client_streams
                tasks.cancel_scope.cancel()
                # end async with
            # end async with
        # end async with
    # end def


def _request(request_id: int, method: str, audit: dict[str, object], **extra: object) -> SessionMessage:
    """A 2026-07-28 request carrying `audit` as this extension's `_meta` object."""
    meta = {
        'io.modelcontextprotocol/protocolVersion': '2026-07-28',
        'io.modelcontextprotocol/clientCapabilities': {'extensions': audit_extension(CAPABILITY)},
        EXTENSION_ID: audit,
    }
    params: dict[str, object] = {'uri': LINKED} if method == 'resources/read' else {'name': 'answer', 'arguments': {}}
    return SessionMessage(
        message=JSONRPCRequest(jsonrpc='2.0', id=request_id, method=method, params={**params, **extra, '_meta': meta})
    )
    # end def


async def _next(stream: Any) -> dict[str, Any]:
    """The next message's JSON, bounded."""
    with anyio.fail_after(TIMEOUT):
        message = await stream.receive()
        # end with
    return message.message.model_dump(by_alias=True, exclude_none=True)
    # end def


async def test_a_host_audits_no_read_of_a_link_from_a_call_it_did_not_audit() -> None:
    """§6.2: a tool whose declaration does not fit is not audited, so neither is a read of what it linked."""
    host = AuditHost('call-1', CAPABILITY)
    tool = _Server(declares=CAPABILITY.model_copy(update={'spec_version': EARLIER_EMITTED_SPEC_VERSION}))
    async with _connection(host, tool, modern=False) as session:
        with anyio.fail_after(TIMEOUT):
            await session.call_tool('answer', {})
            await session.read_resource(LINKED)
            # end with
        # end async with
    assert tool.origins == [None]
    assert host.records() == []
    assert host.anomalies() == []
    # end def


async def test_a_read_without_an_origin_and_a_call_with_one_are_not_audit_negotiated() -> None:
    """§6.2: the session alone does not make a read audited, and `origin` makes a call unaudited."""
    tool = _Server()
    async with _bare_tool(tool) as client:
        await client[1].send(_request(1, 'resources/read', {'session_id': READ}))
        await _next(client[0])
        await client[1].send(_request(2, 'tools/call', {'session_id': CALL, 'origin': READ}))
        answer = await _next(client[0])
        # end async with
    assert tool.negotiated == [False]
    assert tool.served == 0
    assert answer['result'].get('resultType') != 'input_required'
    # end def


async def test_a_retry_that_does_not_carry_the_reads_origin_answers_none_of_its_attempts() -> None:
    """§6.3, §6.4: a read's retry with another `origin` answers no attempt, so the tool serves nothing."""
    tool = _Server()
    async with _bare_tool(tool) as client:
        await client[1].send(_request(1, 'resources/read', {'session_id': READ, 'origin': CALL}))
        round_ = (await _next(client[0]))['result']
        attempt = round_['_meta'][EXTENSION_ID]['events'][0]
        accept = {
            'status': 'accept',
            'seq': 0,
            'record_hash': 'a' * 64,
            'host_ts': '2026-07-15T00:00:01.000Z',
            'previous_hash': '0' * 64,
        }
        other = READ.replace('abc3', 'abc9')
        retry = {'session_id': READ, 'origin': other, 'responses': {attempt['id']: accept}}
        await client[1].send(_request(2, 'resources/read', retry, requestState=round_['requestState']))
        await _next(client[0])
        # end async with
    assert tool.served == 0
    # end def
