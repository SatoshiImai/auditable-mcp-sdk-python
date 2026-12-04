"""The retrieval of an audited read (§6.3, §6.6, §7.7), a session fixed at 0.4, and a partition's versions."""

import pytest

from auditable_mcp import (
    EARLIER_EMITTED_SPEC_VERSION,
    SPEC_VERSION,
    AmcpSession,
    AuditHost,
    Ed25519Signer,
    InProcessTransport,
    KeyRegistry,
    KeyRegistryVerifier,
    Level,
    content_entries,
    generate_tool_key,
    verify_ledger,
)
from auditable_mcp.storage.memory import InMemoryLedgerRepository
from auditable_mcp.transport import AmcpUsageError

CALL = '0198f3a2-5c1e-7000-8000-00000000abc0'
READ = '0198f3a2-5c1e-7000-8000-00000000abc3'
TARGET = {'kind': 'resource', 'ref': 'answer-1'}
ITEMS: list[dict[str, object]] = [
    {'uri': 'janus://answer/1', 'mimeType': 'text/plain', 'text': '査定標準 v1'},
    {'uri': 'janus://answer/1', 'mimeType': 'application/octet-stream', 'blob': 'AAECAw=='},
]


def _read_session(host: AuditHost) -> AmcpSession:
    """A read's session over an in-process host that issued it with `origin`."""
    host.open_session(READ, origin=CALL)
    return AmcpSession(InProcessTransport(host), READ, origin=CALL)
    # end def


async def test_a_retrieval_seals_origin_and_the_contents_it_served() -> None:
    """The attempt and the outcome carry `origin`; the success reports each item served, in order."""
    host = AuditHost('read')
    session = _read_session(host)
    async with session.retrieval(TARGET) as retrieval:
        served = retrieval.served(ITEMS)
        # end async with
    await host.close_session(READ, content=served)
    attempt, success = (record.event for record in host.records())
    assert attempt['origin'] == success['origin'] == CALL
    assert attempt['mutates'] is False
    assert success['contents'] == content_entries(ITEMS)
    assert host.anomalies() == []
    assert verify_ledger(host.records()).ok
    # end def


async def test_content_other_than_the_sealed_is_a_content_mismatch() -> None:
    """§7.7: the host compares what the read delivered with the sealed success outcome."""
    host = AuditHost('read')
    session = _read_session(host)
    async with session.retrieval(TARGET) as retrieval:
        retrieval.served(ITEMS)
        # end async with
    await host.close_session(READ, content=[{'uri': 'janus://answer/1', 'text': 'substituted'}])
    assert [anomaly.kind for anomaly in host.anomalies()] == ['content-mismatch']
    # end def


async def test_a_retrieval_that_never_served_is_failed_and_raises() -> None:
    """A success outcome without `contents` is not a retrieval's; the body must hand over what it serves."""
    host = AuditHost('read')
    session = _read_session(host)
    with pytest.raises(AmcpUsageError):
        async with session.retrieval(TARGET):
            pass
            # end async with
        # end with
    assert [record.event['outcome'] for record in host.records()] == ['attempted', 'failed']
    # end def


async def test_a_call_session_has_no_retrieval() -> None:
    """A retrieval belongs to a read, whose session carries `origin` (§6.3)."""
    session = AmcpSession(InProcessTransport(AuditHost('call')), CALL)
    with pytest.raises(AmcpUsageError):
        session.retrieval(TARGET)
        # end with
    # end def


async def test_an_origin_in_a_call_session_is_refused_as_a_replay() -> None:
    """§7.1 step 4a: an attempt carrying `origin` in a session the host issued with none is a replay."""
    host = AuditHost('call')
    host.open_session(READ)
    session = AmcpSession(InProcessTransport(host), READ, origin=CALL)
    with pytest.raises(Exception, match='host-rejected'):
        async with session.retrieval(TARGET) as retrieval:
            retrieval.served(ITEMS)
            # end async with
        # end with
    assert 'replay-detected' in [anomaly.kind for anomaly in host.anomalies()]
    # end def


def test_origin_must_name_another_session() -> None:
    """§6.3: a read's `origin` is the session of another call."""
    host = AuditHost('read')
    with pytest.raises(ValueError):
        host.open_session(READ, origin=READ)
        # end with
    with pytest.raises(AmcpUsageError):
        AmcpSession(InProcessTransport(host), READ, origin=READ)
        # end with
    # end def


async def test_a_host_fixed_at_0_4_seals_0_4_events_and_audits_no_read() -> None:
    """A binding fixed at 0.4 emits and ingests 0.4 events; reads are audited from 0.5 on."""
    host = AuditHost('a2a', {'spec_version': EARLIER_EMITTED_SPEC_VERSION})
    host.open_session(CALL)
    session = AmcpSession(InProcessTransport(host), CALL, spec_version=EARLIER_EMITTED_SPEC_VERSION)
    async with session.action('tools.call', TARGET, mutates=False, egress=False):
        pass
        # end async with
    assert [record.event['spec_version'] for record in host.records()] == [EARLIER_EMITTED_SPEC_VERSION] * 2
    assert verify_ledger(host.records()).ok
    with pytest.raises(ValueError):
        host.open_session(READ, origin=CALL)
        # end with
    with pytest.raises(ValueError):
        AmcpSession(InProcessTransport(host), READ, origin=CALL, spec_version=EARLIER_EMITTED_SPEC_VERSION)
        # end with
    # end def


async def test_a_0_5_event_on_a_0_4_host_is_schema_invalid() -> None:
    """The host fixes the session's version; an event of another version is not that session's (§6.3)."""
    host = AuditHost('a2a', {'spec_version': EARLIER_EMITTED_SPEC_VERSION})
    host.open_session(CALL)
    with pytest.raises(Exception, match='host-rejected'):
        async with AmcpSession(InProcessTransport(host), CALL).action(
            'tools.call', TARGET, mutates=False, egress=False
        ):
            pass
            # end async with
        # end with
    # The attempt, and the aborted outcome that records the refusal, are both of another version.
    assert [anomaly.kind for anomaly in host.anomalies()] == ['schema-invalid', 'schema-invalid']
    # end def


async def test_a_partition_never_takes_an_earlier_version_after_a_later_one() -> None:
    """§6.3: a 0.4 host does not resume a partition into which 0.5 sessions were recorded."""
    repository = InMemoryLedgerRepository()
    host = AuditHost('p', repository=repository)
    host.open_session(CALL)
    async with AmcpSession(InProcessTransport(host), CALL).action('tools.call', TARGET, mutates=False, egress=False):
        pass
        # end async with
    with pytest.raises(ValueError, match=SPEC_VERSION):
        await AuditHost.resume('p', {'spec_version': EARLIER_EMITTED_SPEC_VERSION}, repository=repository)
        # end with
    # end def


async def test_a_later_version_does_not_continue_an_earlier_session_left_open() -> None:
    """§6.3: no 0.5 session is recorded while a 0.4 session of the partition can still be sealed into."""
    repository = InMemoryLedgerRepository()
    earlier = {'spec_version': EARLIER_EMITTED_SPEC_VERSION}
    host = AuditHost('p', earlier, repository=repository)
    host.open_session(CALL)
    session = AmcpSession(InProcessTransport(host), CALL, spec_version=EARLIER_EMITTED_SPEC_VERSION)
    async with session.action('tools.call', TARGET, mutates=False, egress=False):
        pass
        # end async with
    with pytest.raises(ValueError, match='left open'):
        await AuditHost.resume('p', repository=repository, open_sessions=[CALL])
        # end with
    resumed = await AuditHost.resume('p', repository=repository)
    assert resumed.spec_version == SPEC_VERSION
    # end def


async def test_a_signed_0_4_session_verifies_as_signed() -> None:
    """A 0.4 event's signature is base64url, as every version's from 0.3 on (§5.1, §11.4)."""
    key = generate_tool_key('tool-key')
    registry = KeyRegistry()
    registry.register_tool_key(key)
    capability = {'spec_version': EARLIER_EMITTED_SPEC_VERSION, 'level': Level.L2}
    host = AuditHost('a2a', capability, verifier=KeyRegistryVerifier(registry))
    host.open_session(CALL)
    session = AmcpSession(
        InProcessTransport(host),
        CALL,
        signer=Ed25519Signer.from_tool_key(key),
        spec_version=EARLIER_EMITTED_SPEC_VERSION,
    )
    async with session.action('tools.call', TARGET, mutates=False, egress=False):
        pass
        # end async with
    assert host.anomalies() == []
    assert verify_ledger(host.records(), signature_checker=KeyRegistryVerifier(registry).check).ok
    # end def


async def test_a_read_holds_one_retrieval() -> None:
    """§6.3: the tool refuses a second retrieval in one read rather than learning of it by the host's refusal."""
    session = _read_session(AuditHost('read'))
    async with session.retrieval(TARGET) as retrieval:
        retrieval.served(ITEMS)
        # end async with
    with pytest.raises(AmcpUsageError):
        session.retrieval(TARGET)
        # end with
    # end def


async def test_a_read_left_open_across_a_restart_is_still_checked_against_its_origin_and_content() -> None:
    """§6.3, §7.7: resuming a read's session restores its origin, its retrieval, and what it reported."""
    repository = InMemoryLedgerRepository()
    host = AuditHost('read', repository=repository)
    host.open_session(READ, origin=CALL)
    base = {
        'id': '00000000-0000-4000-8000-000000000001',
        'spec_version': SPEC_VERSION,
        'ts': '2026-07-15T00:00:01.000Z',
        'session_id': READ,
        'origin': CALL,
        'action_type': 'resources.read',
        'mutates': False,
        'egress': False,
        'target_resource': TARGET,
    }
    assert (await host.handle_attempt({**base, 'outcome': 'attempted'}, session_id=READ)).status == 'accept'
    resumed = await AuditHost.resume('read', repository=repository, open_sessions=[READ])
    success = {**base, 'outcome': 'success', 'contents': content_entries(ITEMS)}
    await resumed.handle_outcome(success, session_id=READ)
    await resumed.close_session(READ, content=ITEMS)
    assert resumed.anomalies() == []
    assert [record.event['outcome'] for record in await repository.read_all('read')] == ['attempted', 'success']
    # end def
