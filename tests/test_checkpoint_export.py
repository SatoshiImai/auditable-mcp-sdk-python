"""A checkpoint kept outside the process and read back goes on as the checkpoint it was exported from."""

import dataclasses
import json
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_resume import OTHER_SESSION, READ_SESSION, SESSION, _chain, _event, _eventful, _signed

from auditable_mcp.ledger import SealedRecord
from auditable_mcp.transport import AmcpUsageError
from auditable_mcp.verify import (
    DEFAULT_ADAPTER,
    CheckpointRefused,
    VerifyCheckpoint,
    VerifyReport,
    export_checkpoint,
    import_checkpoint,
    verify_chain,
    verify_ledger,
)
from auditable_mcp.version import VERSION

Verify = Callable[..., VerifyReport]
VERIFIERS = [pytest.param(verify_chain, id='verify_chain'), pytest.param(verify_ledger, id='verify_ledger')]
CONTEXT = 'tenant-a/conversation-1'
OPTIONS: dict[str, Any] = {'signature_checker': lambda *_: True, 'countersignature_required': True}


def _without_checkpoint(report: VerifyReport) -> VerifyReport:
    """The report, the checkpoint left out of what is compared."""
    return dataclasses.replace(report, checkpoint=None)
    # end def


def _kept(checkpoint: VerifyCheckpoint) -> VerifyCheckpoint:
    """Through text and back, as a process that kept it would read it."""
    return import_checkpoint(export_checkpoint(checkpoint, context=CONTEXT), trust_storage=True, context=CONTEXT)
    # end def


def _in_pieces(
    verify: Verify, records: list[SealedRecord], cuts: list[int], options: dict[str, Any], keep: bool
) -> VerifyReport:
    """Verify `records` in pieces cut at `cuts`, each going on from the one before, kept between pieces or not."""
    checkpoint: VerifyCheckpoint | None = None
    report: VerifyReport | None = None
    start = 0
    for end in [*cuts, len(records)]:
        resume_from = _kept(checkpoint) if checkpoint is not None and keep else checkpoint
        report = verify(records[start:end], **options, resume_from=resume_from)
        checkpoint = report.checkpoint
        start = end
        # end for
    assert report is not None
    return report
    # end def


def _exported(verify: Verify, records: list[SealedRecord], **options: Any) -> str:
    checkpoint = verify(records, **options).checkpoint
    assert checkpoint is not None
    return export_checkpoint(checkpoint, context=CONTEXT)
    # end def


def _rewritten(serialized: str, change: Callable[[dict[str, Any]], None]) -> str:
    written = json.loads(serialized)
    change(written)
    return json.dumps(written)
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
@pytest.mark.parametrize('cut', range(len(_eventful()) + 1))
def test_reports_what_the_whole_chain_does_however_it_is_cut(verify: Verify, cut: int) -> None:
    records = _eventful()
    whole = _without_checkpoint(verify(records, **OPTIONS))

    assert _without_checkpoint(_in_pieces(verify, records, [cut], OPTIONS, keep=True)) == whole
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_reports_what_going_on_in_the_process_does_record_by_record(verify: Verify) -> None:
    records = _eventful()
    cuts = list(range(1, len(records)))
    kept = _in_pieces(verify, records, cuts, OPTIONS, keep=True)

    assert _without_checkpoint(kept) == _without_checkpoint(_in_pieces(verify, records, cuts, OPTIONS, keep=False))
    assert _without_checkpoint(kept) == _without_checkpoint(verify(records, **OPTIONS))
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
@pytest.mark.parametrize('cut', range(len(_eventful()) + 1))
def test_writes_back_the_very_text_it_read(verify: Verify, cut: int) -> None:
    serialized = _exported(verify, _eventful()[:cut], **OPTIONS)
    read = import_checkpoint(serialized, trust_storage=True, context=CONTEXT)

    assert export_checkpoint(read, context=CONTEXT) == serialized
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_reads_one_text_back_twice_as_two_checkpoints_each_going_on_alike(verify: Verify) -> None:
    records = _eventful()
    serialized = _exported(verify, records[:5], **OPTIONS)
    whole = _without_checkpoint(verify(records, **OPTIONS))

    for _ in range(2):
        resume_from = import_checkpoint(serialized, trust_storage=True, context=CONTEXT)
        assert _without_checkpoint(verify(records[5:], **OPTIONS, resume_from=resume_from)) == whole
        # end for
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
def test_is_refused_going_on_under_other_out_of_band_inputs(verify: Verify) -> None:
    records = _eventful()
    resume_from = import_checkpoint(_exported(verify, records[:5], **OPTIONS), trust_storage=True, context=CONTEXT)

    with pytest.raises(AmcpUsageError):
        verify(records[5:], resume_from=resume_from)
        # end with
    # end def


@pytest.mark.parametrize('verify', VERIFIERS)
@pytest.mark.parametrize('principal', ['principal-1', 7, 2**70, 1.5, False, None])
def test_carries_an_expected_principal_compared_as_it_was(verify: Verify, principal: object) -> None:
    records = _eventful()
    resume_from = import_checkpoint(
        _exported(verify, records[:5], expected_principal=principal), trust_storage=True, context=CONTEXT
    )

    verify(records[5:], expected_principal=principal, resume_from=resume_from)
    with pytest.raises(AmcpUsageError):
        verify(records[5:], expected_principal='another', resume_from=resume_from)
        # end with
    # end def


def _going(verify: Verify, records: list[SealedRecord], **options: Any) -> VerifyReport:
    first = verify(records[:1], **options).checkpoint
    assert first is not None
    return _without_checkpoint(verify(records[1:], **options, resume_from=_kept(first)))
    # end def


def test_tells_an_outcome_of_an_attempt_sealed_before_the_cut_from_a_refusal() -> None:
    records = _chain([_signed(_event(1), 0), _signed(_event(1, 'aborted', reason='host-rejected'), 2)])
    options = {'signature_checker': lambda *_: True}
    whole = _without_checkpoint(verify_chain(records, **options))

    assert whole.issues
    assert _going(verify_chain, records, **options) == whole
    # end def


def test_counts_the_origin_of_an_outcome_of_a_read_attempted_before_the_cut() -> None:
    records = _chain(
        [
            _event(7, session_id=READ_SESSION, origin=SESSION),
            _event(7, 'success', session_id=READ_SESSION, origin=OTHER_SESSION),
        ]
    )
    whole = _without_checkpoint(verify_ledger(records))

    assert 'replay-detected' in [issue.kind for issue in whole.issues]
    assert _going(verify_ledger, records) == whole
    # end def


def test_is_exported_only_when_a_verification_returned_it_under_a_context() -> None:
    checkpoint = verify_chain(_eventful()).checkpoint
    assert checkpoint is not None

    with pytest.raises(CheckpointRefused):
        export_checkpoint(VerifyCheckpoint(count=1, computed_digest='0' * 64), context=CONTEXT)
        # end with
    with pytest.raises(CheckpointRefused):
        export_checkpoint(checkpoint, context='')
        # end with
    # end def


def test_is_not_exported_with_an_attempt_id_of_a_type_it_cannot_carry() -> None:
    class Opaque:
        """An id an adapter of its own might give."""

        # end class

    adapter = dataclasses.replace(DEFAULT_ADAPTER, id_of=lambda _event: Opaque())
    checkpoint = verify_chain(_eventful(), adapter=adapter).checkpoint
    assert checkpoint is not None

    with pytest.raises(CheckpointRefused):
        export_checkpoint(checkpoint, context=CONTEXT)
        # end with
    # end def


def test_is_imported_only_when_the_caller_trusts_its_storage_under_its_context() -> None:
    serialized = _exported(verify_chain, _eventful()[:5])

    with pytest.raises(CheckpointRefused):
        import_checkpoint(serialized, trust_storage=False, context=CONTEXT)  # type: ignore[arg-type]
        # end with
    with pytest.raises(CheckpointRefused):
        import_checkpoint(serialized, trust_storage=True, context='tenant-a/conversation-2')
        # end with
    with pytest.raises(CheckpointRefused):
        import_checkpoint(serialized, trust_storage=True, context='')
        # end with
    # end def


@pytest.mark.parametrize(
    'change',
    [
        pytest.param(lambda w: w.update(format='auditable-mcp-checkpoint/2'), id='another format'),
        pytest.param(lambda w: w.update(sdk='auditable-mcp-sdk-python@0.5.1'), id='another SDK version'),
        pytest.param(lambda w: w.update(sdk=f'auditable-mcp-sdk-ts@{VERSION}'), id='another language'),
        pytest.param(lambda w: w.update(kind='ledger'), id='another kind'),
        pytest.param(lambda w: w.update(count=4), id='a count its state does not hold'),
        pytest.param(lambda w: w.update(computedDigest={'s': 'f' * 64}), id='a digest its state does not hold'),
        pytest.param(lambda w: w['state'].pop('chain'), id='a state missing a field'),
        pytest.param(lambda w: w.update(inputs={'x': 1}), id='inputs of no form it writes'),
    ],
)
def test_is_refused_when_the_text_is_not_what_it_wrote(change: Callable[[dict[str, Any]], None]) -> None:
    serialized = _exported(verify_chain, _eventful()[:5])

    with pytest.raises(CheckpointRefused):
        import_checkpoint(_rewritten(serialized, change), trust_storage=True, context=CONTEXT)
        # end with
    # end def


def test_is_refused_when_it_is_not_json_and_the_refusal_is_a_usage_error() -> None:
    with pytest.raises(AmcpUsageError):
        import_checkpoint('{"format":', trust_storage=True, context=CONTEXT)
        # end with
    # end def


def test_a_ledger_cut_back_past_a_kept_checkpoint_is_reported_as_digest_mismatch() -> None:
    records = _eventful()
    checkpoint = import_checkpoint(_exported(verify_chain, records), trust_storage=True, context=CONTEXT)
    cut = verify_chain(records[:-3], anchored_digest=checkpoint.computed_digest)

    assert 'digest-mismatch' in [issue.kind for issue in cut.issues]
    # end def


def _deep(depth: int) -> str:
    return '[' * depth + '"x"' + ']' * depth
    # end def


@pytest.mark.parametrize(
    'change',
    [
        pytest.param(lambda text: text.replace('{"i":"0"}', '{"i":"--5"}', 1), id='an int of no form it writes'),
        pytest.param(
            lambda text: text.replace('{"i":"0"}', '{"i":"\u00b2"}', 1), id='an int of a digit it never writes'
        ),
        pytest.param(lambda text: text.replace('"count":5', '"count":NaN', 1), id='NaN'),
        pytest.param(
            lambda text: text.replace('"format":', f'"deep":{_deep(100_000)},"format":', 1), id='nested too deep'
        ),
    ],
)
def test_is_refused_as_checkpoint_refused_and_nothing_else(change: Callable[[str], str]) -> None:
    serialized = _exported(verify_chain, _eventful()[:5], **OPTIONS)
    changed = change(serialized)
    assert changed != serialized

    with pytest.raises(CheckpointRefused):
        import_checkpoint(changed, trust_storage=True, context=CONTEXT)
        # end with
    # end def


@pytest.mark.parametrize(
    'change',
    [
        pytest.param(
            lambda w: w['state']['chain']['accounting']['groups'].append([{'s': 'x'}, [{'s': 'y'}]]),
            id='a group of no form it writes',
        ),
        pytest.param(
            lambda w: w['state']['chain'].update(prev_recomputed={'i': '5'}), id='a computed digest that is no string'
        ),
        pytest.param(
            lambda w: w['state']['chain']['record_issues'].append(
                {'seq': {'n': None}, 'kind': {'i': '1'}, 'detail': {'s': 'd'}}
            ),
            id='a finding of no form it writes',
        ),
    ],
)
def test_is_refused_when_its_state_is_not_of_the_form_it_writes(change: Callable[[dict[str, Any]], None]) -> None:
    serialized = _exported(verify_chain, _eventful()[:5], **OPTIONS)

    with pytest.raises(CheckpointRefused):
        import_checkpoint(_rewritten(serialized, change), trust_storage=True, context=CONTEXT)
        # end with
    # end def


def test_the_version_a_checkpoint_is_written_under_is_the_package_version() -> None:
    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / 'pyproject.toml').read_text())

    assert pyproject['project']['version'] == VERSION
    # end def
