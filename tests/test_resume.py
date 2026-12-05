"""Going on from where a verification stopped reports what a verification of the whole chain would (§11.4)."""

import dataclasses
from collections.abc import Callable
from typing import Any

import pytest

from auditable_mcp.ledger import Ledger, SealedRecord
from auditable_mcp.models import SPEC_VERSION
from auditable_mcp.transport import AmcpUsageError
from auditable_mcp.verify import ExpectedIdentity, VerifyCheckpoint, VerifyReport, verify_chain, verify_ledger

SESSION = '0198f3a2-5c1e-7000-8000-00000000abc0'
OTHER_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc1'
READ_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc2'

Verify = Callable[..., VerifyReport]
VERIFIERS = [pytest.param(verify_chain, id='verify_chain'), pytest.param(verify_ledger, id='verify_ledger')]


def _id(n: int) -> str:
    """A stable valid event id."""
    return f'00000000-0000-4000-8000-{n:012x}'
    # end def


def _event(n: int, outcome: str = 'attempted', **overrides: object) -> dict[str, object]:
    """A wire event with an overridable outcome and fields."""
    event: dict[str, object] = {
        'id': _id(n),
        'spec_version': SPEC_VERSION,
        'ts': '2026-07-15T00:00:01.000Z',
        'session_id': SESSION,
        'action_type': 'db.read',
        'mutates': False,
        'egress': False,
        'target_resource': {'kind': 'table', 'ref': 'customers'},
        'outcome': outcome,
    }
    event.update(overrides)
    return event
    # end def


def _signed(event: dict[str, object], signer_seq: int) -> dict[str, object]:
    """The event as a Level-2 event numbered `signer_seq`."""
    return {**event, 'key_id': 'k1', 'signer_seq': signer_seq, 'signature': 'stub'}
    # end def


def _chain(events: list[dict[str, object]]) -> list[SealedRecord]:
    """Seal `events` into a fresh partition."""
    ledger = Ledger('tenant-a')
    for index, event in enumerate(events):
        ledger.append(event, f'2026-07-15T00:00:{index + 1:02d}.000Z')
        # end for
    return ledger.records()
    # end def


def _eventful() -> list[SealedRecord]:
    """A chain holding a finding of every kind that spans records.

    A refusal that accounts for an earlier gap only once it is sealed, a signer_seq sealed twice, an orphaned
    outcome, a version that goes backwards, a read with two origins, a mutated record, and an outcome that
    correlates to an attempt sealed long before it.
    """
    earlier = {key: value for key, value in _event(20).items() if key != 'session_id'}
    records = _chain(
        [
            _signed(_event(1), 0),
            _signed(_event(2), 2),
            _event(3, session_id=OTHER_SESSION),
            _signed(_event(4), 3),
            _signed(_event(5), 3),
            _event(6, 'success'),
            _event(7, session_id=READ_SESSION, origin=SESSION),
            _event(8, session_id=READ_SESSION, origin=OTHER_SESSION),
            {**earlier, 'spec_version': 'auditable-mcp/0.2', 'call_id': 'call-1'},
            _event(3, 'success', session_id=OTHER_SESSION),
            _signed(_event(9, 'aborted', reason='host-rejected'), 1),
            _signed(_event(10), 6),
        ]
    )
    mutated = records[3]
    records[3] = dataclasses.replace(mutated, event={**mutated.event, 'action_type': 'db.write'})
    return records
    # end def


def _without_checkpoint(report: VerifyReport) -> VerifyReport:
    """The report with its checkpoint left out, for comparing what it reports."""
    return dataclasses.replace(report, checkpoint=None)
    # end def


def _in_pieces(verify: Verify, records: list[SealedRecord], cuts: list[int], **options: Any) -> VerifyReport:
    """Verify `records` in pieces cut at `cuts`, each piece going on from the one before."""
    checkpoint: VerifyCheckpoint | None = None
    report: VerifyReport | None = None
    start = 0
    for end in [*cuts, len(records)]:
        report = verify(records[start:end], resume_from=checkpoint, **options)
        checkpoint = report.checkpoint
        start = end
        # end for
    assert report is not None
    return report
    # end def


OPTIONS: dict[str, Any] = {'signature_checker': lambda event: True, 'countersignature_required': True}


@pytest.mark.parametrize('verify', VERIFIERS)
def test_the_chain_holds_findings_so_the_comparisons_compare_findings(verify: Verify) -> None:
    assert len(verify(_eventful(), **OPTIONS).issues) > 4
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_reports_what_the_whole_chain_reports_wherever_it_is_cut(verify: Verify) -> None:
    records = _eventful()
    whole = _without_checkpoint(verify(records, **OPTIONS))
    for cut in range(len(records) + 1):
        assert _without_checkpoint(_in_pieces(verify, records, [cut], **OPTIONS)) == whole, f'cut at {cut}'
        # end for
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_reports_what_the_whole_chain_reports_going_on_record_by_record(verify: Verify) -> None:
    records = _eventful()
    cuts = list(range(1, len(records)))
    assert _without_checkpoint(_in_pieces(verify, records, cuts, **OPTIONS)) == _without_checkpoint(
        verify(records, **OPTIONS)
    )
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_compares_the_anchored_digest_with_the_tail_of_the_whole_chain(verify: Verify) -> None:
    records = _eventful()
    tail = verify(records, **OPTIONS).computed_digest
    first = verify(records[:5], **OPTIONS)
    rest = verify(records[5:], tail, resume_from=first.checkpoint, **OPTIONS)
    assert 'digest-mismatch' not in {issue.kind for issue in rest.issues}
    wrong = verify(records[5:], '0' * 64, resume_from=first.checkpoint, **OPTIONS)
    assert 'digest-mismatch' in {issue.kind for issue in wrong.issues}
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_leaves_a_checkpoint_as_it_was_so_it_can_be_gone_on_from_twice(verify: Verify) -> None:
    records = _eventful()
    first = verify(records[:6], **OPTIONS)
    once = _without_checkpoint(verify(records[6:], resume_from=first.checkpoint, **OPTIONS))
    twice = _without_checkpoint(verify(records[6:], resume_from=first.checkpoint, **OPTIONS))
    assert twice == once
    assert first.checkpoint is not None and first.checkpoint.count == 6
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_finds_a_chain_rewritten_under_the_checkpoint(verify: Verify) -> None:
    clean = _chain([_event(1), _event(1, 'success')])
    other = _chain([_event(2), _event(2, 'success')])
    first = verify(clean[:1])
    kinds = {issue.kind for issue in verify(other[1:], resume_from=first.checkpoint).issues}
    assert 'record-hash-mismatch' in kinds
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_finds_records_missing_after_the_checkpoint_as_a_seq_gap(verify: Verify) -> None:
    clean = _chain([_event(1), _event(2), _event(3)])
    first = verify(clean[:1])
    assert 'seq-gap' in {issue.kind for issue in verify(clean[2:], resume_from=first.checkpoint).issues}
    # end def


def test_refuses_a_position_made_up_outside_a_verification() -> None:
    records = _chain([_event(1), _event(1, 'success')])
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=VerifyCheckpoint(count=1, computed_digest='0' * 64))
        # end with
    # end def


def test_refuses_to_go_on_with_the_other_function() -> None:
    records = _chain([_event(1), _event(1, 'success')])
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=verify_chain(records[:1]).checkpoint)
        # end with
    with pytest.raises(AmcpUsageError):
        verify_chain(records[1:], resume_from=verify_ledger(records[:1]).checkpoint)
        # end with
    # end def


def test_refuses_to_go_on_under_other_out_of_band_inputs() -> None:
    records = _chain([_event(1), _event(1, 'success')])
    first = verify_ledger(records[:1], countersignature_required=False)
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=first.checkpoint, countersignature_required=True)
        # end with
    principal = verify_ledger(records[:1], expected_principal='a')
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=principal.checkpoint, expected_principal='b')
        # end with
    identity = verify_ledger(records[:1], expected_identity=ExpectedIdentity(log_id='x', host_key_ids=frozenset({'k'})))
    with pytest.raises(AmcpUsageError):
        verify_ledger(
            records[1:],
            resume_from=identity.checkpoint,
            expected_identity=ExpectedIdentity(log_id='y', host_key_ids=frozenset({'k'})),
        )
        # end with
    # end def


def test_says_how_far_it_read_and_the_tail_it_computed() -> None:
    report = verify_ledger(_chain([_event(1), _event(1, 'success')]))
    assert report.checkpoint is not None
    assert report.checkpoint.count == 2
    assert report.checkpoint.computed_digest == report.computed_digest
    # end def


def _awkward() -> list[SealedRecord]:
    """Records that cannot be canonicalized, and one claiming the `seq` of a record before it."""
    records = _chain([_event(1), _event(2), _event(3), _event(4), _event(5), _event(5, 'success')])
    records[1] = dataclasses.replace(
        records[1], event={key: value for key, value in records[1].event.items() if key != 'action_type'}
    )
    records[2] = dataclasses.replace(records[2], event={**records[2].event, 'n': 2**60})
    records[3] = dataclasses.replace(records[3], seq=1, event={**records[3].event, 'n': 2**60})
    return records
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_reports_what_the_whole_chain_reports_around_records_that_cannot_be_canonicalized(verify: Verify) -> None:
    """A finding the chain makes later for a `seq` decides what the ledger reports of it, whichever piece it is in."""
    records = _awkward()
    whole = verify(records)
    for cut in range(len(records) + 1):
        assert _in_pieces(verify, records, [cut]) == whole, f'cut at {cut}'
        # end for
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_a_piece_of_no_records_changes_nothing(verify: Verify) -> None:
    records = _eventful()
    assert _in_pieces(verify, records, [4, 4, 4, 9], **OPTIONS) == verify(records, **OPTIONS)
    # end def


def test_refuses_to_go_on_with_a_checker_where_there_was_none() -> None:
    """Checked up to the checkpoint and not after, a chain would report what no verification of it reports."""
    records = _chain([_event(1), _event(1, 'success')])
    first = verify_ledger(records[:1])
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=first.checkpoint, signature_checker=lambda event: True)
        # end with
    with pytest.raises(AmcpUsageError):
        verify_ledger(records[1:], resume_from=first.checkpoint, countersignature_checker=lambda key, sig, data: True)
        # end with
    # end def


def test_refuses_what_is_not_a_checkpoint_as_a_usage_error() -> None:
    records = _chain([_event(1), _event(1, 'success')])
    for not_one in ({'count': 1, 'computed_digest': '0' * 64}, 'checkpoint'):
        with pytest.raises(AmcpUsageError):
            verify_ledger(records[1:], resume_from=not_one)  # type: ignore[arg-type]
            # end with
        # end for
    # end def


def test_two_reports_of_the_same_findings_are_equal_whichever_verification_made_them() -> None:
    records = _eventful()
    assert verify_ledger(records, **OPTIONS) == verify_ledger(records, **OPTIONS)
    # end def
