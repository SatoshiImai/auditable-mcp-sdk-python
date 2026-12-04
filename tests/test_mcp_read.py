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
from mcp.types import (
    BlobResourceContents,
    CallToolRequestParams,
    CallToolResult,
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
from auditable_mcp.mcp import McpAuditReceiver, McpAuditTransport
from auditable_mcp.models import SPEC_VERSION, AuditCapability, Countersign, Level, TargetResource
from auditable_mcp.session import AmcpSession
from auditable_mcp.verify import verify_ledger

CAPABILITY = AuditCapability(spec_version=SPEC_VERSION, level=Level.L1, attempt='request', countersign=Countersign.NONE)
LINKED = 'janus://answer/1'
UNLINKED = 'janus://answer/2'
TIMEOUT = 5.0
BINDINGS = pytest.mark.parametrize('modern', [True, False], ids=['section-6.4-mrtr', 'section-6.5-initialize'])


class _Server:
    """A tool that answers with a link, and serves the linked resource as an audited retrieval."""

    def __init__(self, *, substitute: bool = False) -> None:
        """Serve what was sealed, or with `substitute` other text than the retrieval reported."""
        self.substitute = substitute
        self.origins: list[str | None] = []
        # end def

    def build(self, transport: McpAuditTransport) -> Server:
        """The MCP server over `transport`."""
        server = Server('linking-tool')

        async def list_tools(_context: object, _params: PaginatedRequestParams) -> ListToolsResult:
            return ListToolsResult(tools=[Tool(name='answer', description='answer', inputSchema={'type': 'object'})])
            # end def

        async def call_tool(context: Any, _params: CallToolRequestParams) -> CallToolResult:
            call = transport.call(context.request_id)
            call.negotiate(CAPABILITY)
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
            negotiation = call.negotiate(CAPABILITY)
            self.origins.append(call.origin)
            items: list[dict[str, object]] = [
                {'uri': str(params.uri), 'mimeType': 'text/plain', 'text': '査定標準 v1'},
                {'uri': str(params.uri), 'mimeType': 'application/octet-stream', 'blob': 'AAECAw=='},
            ]
            if negotiation.negotiated and call.origin is not None:
                session = AmcpSession(call, call.session_id, origin=call.origin)
                async with session.retrieval(TargetResource(kind='resource', ref='answer-1')) as retrieval:
                    retrieval.served(items)
                    # end async with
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
        async with McpAuditTransport(server_streams[0], server_streams[1], CAPABILITY) as transport:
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
