"""Verify a sealed ledger for non-tampering and completeness (§8.3, §10.7).

The chain is recomputed from the record bodies rather than read from the stored hashes, so any
mutation of an event propagates to the tail digest and is localized. An out-of-band anchored digest
(§8.3) catches a fully re-linked rewrite or truncation that an internally-consistent chain cannot.
This is a read-only auditor over records that may come straight from a `Ledger` or be reloaded from
untrusted storage. `verify_chain` checks chain integrity alone (§8.3); `verify_ledger` adds A-MCP
event-schema validation on top (§7.1).
"""

import json
import math
import re
import weakref
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal, cast

from auditable_mcp import fields, reasons
from auditable_mcp.canonical import MAX_SAFE_INTEGER, CanonicalizationError, outside_canonical_domain
from auditable_mcp.hashing import GENESIS_HASH, compute_record_hash, countersignature_payload
from auditable_mcp.ledger import SealedRecord
from auditable_mcp.models import KNOWN_SPEC_VERSIONS, Outcome, first_sealed_validation_error
from auditable_mcp.transport import AmcpUsageError
from auditable_mcp.version import VERSION

# A verifier reports only the §7.6 Tier-1 anomaly kinds. Aliased here for convenience; finer causes
# (out-of-order, a broken previous_hash link) go in the issue `detail` as a Tier-2 diagnostic.
SEQ_GAP = reasons.SEQ_GAP
RECORD_HASH_MISMATCH = reasons.RECORD_HASH_MISMATCH
DIGEST_MISMATCH = reasons.DIGEST_MISMATCH
PRINCIPAL_MISMATCH = reasons.PRINCIPAL_MISMATCH
ORPHANED_OUTCOME = reasons.ORPHANED_OUTCOME
SIGNATURE_INVALID = reasons.SIGNATURE_INVALID
SIGNER_SEQ_GAP = reasons.SIGNER_SEQ_GAP
HOST_SIGNATURE_INVALID = reasons.HOST_SIGNATURE_INVALID
REPLAY_DETECTED = reasons.REPLAY_DETECTED
SCHEMA_INVALID = reasons.SCHEMA_INVALID

# Before v0.3 an event named its call by `call_id` rather than by an audit session (§11.4 reads each
# record in its own version's shape).
_EARLIER_CALL_ID = 'call_id'


# Resolves a `host_key_id` and verifies a detached signature over canonical bytes (§7.1). Synchronous
# because offline ledger verification reads stored records and does no I/O; `CountersignatureRegistryVerifier.check`
# is the registry-backed implementation.
CountersignatureChecker = Callable[[str, str, bytes], bool]

# Verifies a sealed Level-2 event's own `signature` against the out-of-band key registry (§7.4).
# Synchronous for the same reason as CountersignatureChecker; `KeyRegistryVerifier.check` implements it.
SignatureChecker = Callable[[Mapping[str, object]], bool]


@dataclass(frozen=True)
class ExpectedIdentity:
    """The identity a partition is expected to hold, supplied out-of-band (§10.10 construction 1).

    A `log_id` is distinct only among one host's chains, so the identity is the `log_id` together with
    the `host_key_id`s that host countersigns the partition under.

    Attributes:
        log_id: The `log_id` every record of the partition is countersigned under.
        host_key_ids: The `host_key_id`s the partition's host countersigns under.
    """

    log_id: str
    host_key_ids: frozenset[str]
    # end class


# The countersignature triple's size: a record binds an identity only when it carries all of it.
_TRIPLE_SIZE = 3

# Published versions in publication order; a chain's versions do not go backwards (§11.4).
_VERSION_RANK = {version: rank for rank, version in enumerate(KNOWN_SPEC_VERSIONS)}


@dataclass(frozen=True)
class VerifyIssue:
    """A single verification failure. `seq` is None for whole-ledger issues (e.g. digest mismatch)."""

    seq: int | None
    kind: str
    detail: str
    # end class


@dataclass(frozen=True, eq=False)
class VerifyCheckpoint:
    """Where a verification stopped, to go on from once the chain has grown (`resume_from`).

    It stands for everything the §11.4 procedures carry from one record to the next, held by the verifier,
    so that a later verification of the records sealed since reports what one of the whole chain would.
    Made only by `verify_chain` and `verify_ledger`: a checkpoint always stands on a chain this verifier
    recomputed from genesis, and a position supplied from elsewhere is refused. Using one does not change it.

    Attributes:
        count: How many records the verification has read: the `seq` the next record must carry.
        computed_digest: The recomputed `record_hash` of the last record read.
    """

    count: int
    computed_digest: str
    # end class


@dataclass(frozen=True)
class VerifyReport:
    """The result of verifying a ledger.

    `ok` is True when the checks that ran found nothing. It is not the same as having checked
    everything: countersignature determination and Level-2 signature re-verification both need an out-of-band
    registry, and a verifier without one performs neither. §11.4 requires that to be reported rather
    than left as an absence of anomalies - an unchecked signature and a valid one are not the same
    finding - so `unchecked` names every check that was applicable and did not run, and `complete`
    is the answer a caller wants when it means "verified".
    """

    ok: bool
    count: int
    computed_digest: str
    issues: list[VerifyIssue]
    unchecked: tuple[str, ...] = ()
    # Where this verification stopped, to go on from with `resume_from`. Not compared: two reports of the same
    # findings are equal whichever verification made them.
    checkpoint: VerifyCheckpoint | None = field(default=None, compare=False)

    @property
    def complete(self) -> bool:
        """True when nothing was found and nothing applicable was skipped (§11.4)."""
        return self.ok and not self.unchecked
        # end def

    # end class


def _top_level_id(event: Mapping[str, object]) -> object:
    """Default correlation-key accessor: the audit session and the `id` of a bare a-MCP event.

    An outcome correlates to an attempt of its own audit session only (§7.2), so the key is the pair. A
    record sealed before v0.3 names its call by `call_id` instead, which scopes it the same way.
    """
    event_id = event.get(fields.ID)
    if event_id is None:
        return None
        # end if
    scope = event.get(fields.SESSION_ID, event.get(_EARLIER_CALL_ID))
    return (scope, event_id)
    # end def


def _top_level_is_attempt(event: Mapping[str, object]) -> bool:
    """Default attempt predicate: a bare a-MCP event whose outcome is `attempted`."""
    return event.get(fields.OUTCOME) == Outcome.ATTEMPTED
    # end def


def _identity_event(event: Mapping[str, object]) -> object:
    """Default embedded-event accessor: the sealed event is itself the a-MCP event."""
    return event
    # end def


def _no_principal(event: Mapping[str, object]) -> object:
    """Default principal accessor: a bare a-MCP event binds no governed identity."""
    del event
    return None
    # end def


@dataclass(frozen=True)
class RecordAdapter:
    """How the verifier reads a-MCP correlation fields, the embedded event, and the governed identity.

    The defaults read a bare, top-level a-MCP event. A caller that seals a-MCP records inside another
    envelope (e.g. SEP-3004) injects accessors that reach into it, so the verifier can correlate,
    schema-check, and principal-match the enveloped event without the SDK importing any specific
    envelope shape. Override only the accessors you need; the rest keep the top-level defaults.

    Attributes:
        id_of: Extract the correlation key that pairs an attempt with its terminal outcome. None means
            the record names no call and is exempt from correlation - an envelope that seals records
            which are not tool calls says so here.
        is_attempt: True when the record is an attempt, False for a terminal outcome.
        event_of: Extract the embedded a-MCP event that `verify_ledger` schema-checks.
        principal_of: Extract the governed identity a record is attributed to, compared against
            `expected_principal`. Defaults to None - a bare a-MCP event binds no identity (attributing a
            record to a principal is the envelope's concern, not a-MCP's). A deployment that seals
            records inside an identity-binding envelope (e.g. SEP-3004, whose protected core carries
            `principal_id`) reads that identity here. Normalization (e.g. tenant hierarchy) belongs
            here, so the comparison stays a strict equality.
    """

    id_of: Callable[[Mapping[str, object]], object] = _top_level_id
    is_attempt: Callable[[Mapping[str, object]], bool] = _top_level_is_attempt
    event_of: Callable[[Mapping[str, object]], object] = _identity_event
    principal_of: Callable[[Mapping[str, object]], object] = _no_principal
    # end class


DEFAULT_ADAPTER = RecordAdapter()

# The refusals that account for an unsealed attempt's `signer_seq` (§7.2, §11.4): the tool declined to
# act because the host did not accept, so the attempt it numbered is not in the chain.
_REFUSAL_REASONS = frozenset({reasons.HOST_REJECTED, reasons.HOST_UNAVAILABLE})


@dataclass(frozen=True)
class UnaccountedSignerSeq:
    """A maximal run of `signer_seq` values missing from one key's sequence in one audit session.

    No sealed refusal accounts for any value in it (§11.4); `first` and `last` are inclusive.
    """

    key_id: str
    session_id: str
    first: int
    last: int
    # end class


def _count(value: object) -> int | None:
    """A `signer_seq` as the integer it is - an int or an integral float in the §8.1 domain - or None."""
    if isinstance(value, bool):
        return None
        # end if
    if isinstance(value, int):
        return value if 0 <= value <= MAX_SAFE_INTEGER else None
        # end if
    if isinstance(value, float) and value.is_integer() and 0 <= value <= MAX_SAFE_INTEGER:
        return int(value)
        # end if
    return None
    # end def


def _numbered(event: Mapping[str, object]) -> tuple[str, str, int] | None:
    """The (`key_id`, `session_id`, `signer_seq`) an event is numbered under (§7.4), or None."""
    key_id, session_id = event.get(fields.KEY_ID), event.get(fields.SESSION_ID)
    signer_seq = _count(event.get(fields.SIGNER_SEQ))
    if isinstance(key_id, str) and isinstance(session_id, str) and signer_seq is not None:
        return key_id, session_id, signer_seq
        # end if
    return None
    # end def


def _missing_runs(present: set[int]) -> list[list[int]]:
    """The values from 0 to the largest in `present` that are not in it, as `[first, last]` runs.

    Computed from the gaps between present values, so a value near 2^53 costs one run (§11.4).

    Args:
        present: The sealed `signer_seq` values of one key and session.

    Returns:
        The maximal runs of missing values, ascending.
    """
    runs: list[list[int]] = []
    following = 0
    for value in sorted(present):
        if value > following:
            runs.append([following, value - 1])
            # end if
        following = value + 1
        # end for
    return runs
    # end def


def unaccounted_signer_seq(events: Iterable[Mapping[str, object]]) -> list[UnaccountedSignerSeq]:
    """Run §11.4's accounting over the sealed a-MCP events of one partition.

    A verifier does not see the events a host rejected, so a rejected attempt leaves its `signer_seq`
    missing from the sealed sequence; the sealed refusal of that attempt accounts for it. The procedure
    is pinned so that two verifiers report the same values for one ledger:

    1. Per key and session, the missing values are those from 0 to the largest sealed value that are
       not sealed.
    2. The refusals are the sealed `aborted` outcomes with `host-rejected` or `host-unavailable` to
       which no sealed attempt correlates - none with the same `session_id` and `id` sealed before
       it - in ascending `signer_seq`.
    3. Each refusal accounts for the smallest missing value below its own not yet accounted for.
    4. What is left is unaccounted, one entry per maximal run.

    Events that carry no `session_id` were sealed before v0.3, when the sequence was per key; they are
    not numbered this way and are left out.

    Args:
        events: The embedded a-MCP events of the partition's sealed records, in chain order.

    Returns:
        One entry per maximal run of unaccounted values, per key and session in order of first
        appearance, ascending.
    """
    accounting = _Accounting()
    for event in events:
        accounting.read(event)
        # end for
    return accounting.unaccounted()
    # end def


@dataclass
class _Accounting:
    """What §11.4's accounting has read so far, carried from one record to the next and across a checkpoint."""

    sealed_attempts: set[tuple[object, object]] = field(default_factory=set)
    # Per key and session: each sealed `signer_seq`, and whether its record is a refusal (§7.2).
    groups: dict[tuple[str, str], list[tuple[int, bool]]] = field(default_factory=dict)

    def read(self, event: object) -> None:
        """Read one event, in chain order."""
        if not isinstance(event, Mapping):
            return
            # end if
        # An outcome correlates only with an attempt sealed before it (§7.2).
        correlation_key = (event.get(fields.SESSION_ID), event.get(fields.ID))
        correlated = correlation_key in self.sealed_attempts
        if event.get(fields.OUTCOME) == Outcome.ATTEMPTED:
            self.sealed_attempts.add(correlation_key)
            # end if
        numbered = _numbered(event)
        if numbered is not None:
            key_id, session_id, signer_seq = numbered
            refusal = (
                event.get(fields.OUTCOME) == Outcome.ABORTED
                and event.get(fields.REASON) in _REFUSAL_REASONS
                and not correlated
            )
            self.groups.setdefault((key_id, session_id), []).append((signer_seq, refusal))
            # end if
        # end def

    def unaccounted(self) -> list[UnaccountedSignerSeq]:
        """The unaccounted runs of what has been read, leaving the accounting as it was."""
        unaccounted: list[UnaccountedSignerSeq] = []
        for (key_id, session_id), group in self.groups.items():
            missing = _missing_runs({signer_seq for signer_seq, _refusal in group})
            refusals = sorted(signer_seq for signer_seq, refusal in group if refusal)
            # The smallest value still missing below a refusal is always the first of the first run.
            for refusal in refusals:
                if not missing or missing[0][0] >= refusal:
                    continue
                    # end if
                missing[0][0] += 1
                if missing[0][0] > missing[0][1]:
                    missing.pop(0)
                    # end if
                # end for
            unaccounted.extend(
                UnaccountedSignerSeq(key_id=key_id, session_id=session_id, first=first, last=last)
                for first, last in missing
            )
            # end for
        return unaccounted
        # end def

    def copy(self) -> '_Accounting':
        """A copy that reading does not share with this one."""
        return _Accounting(
            sealed_attempts=set(self.sealed_attempts),
            groups={group: list(values) for group, values in self.groups.items()},
        )
        # end def

    # end class


@dataclass
class _ChainState:
    """Everything `verify_chain` carries from one record to the next."""

    count: int = 0
    prev_recomputed: str = GENESIS_HASH
    attempted_ids: set[object] = field(default_factory=set)
    numbered: set[tuple[str, str, int]] = field(default_factory=set)
    countersignature_unchecked: bool = False
    l2_unchecked: bool = False
    # The findings of the records read, in chain order; the whole-chain findings are added at the end.
    record_issues: list[VerifyIssue] = field(default_factory=list)
    accounting: _Accounting = field(default_factory=_Accounting)

    def copy(self) -> '_ChainState':
        """A copy that reading does not share with this one."""
        return _ChainState(
            count=self.count,
            prev_recomputed=self.prev_recomputed,
            attempted_ids=set(self.attempted_ids),
            numbered=set(self.numbered),
            countersignature_unchecked=self.countersignature_unchecked,
            l2_unchecked=self.l2_unchecked,
            record_issues=list(self.record_issues),
            accounting=self.accounting.copy(),
        )
        # end def

    # end class


@dataclass
class _LedgerState:
    """What `verify_ledger` carries beyond the chain's."""

    sealed_errors: list[VerifyIssue] = field(default_factory=list)
    regressions: list[VerifyIssue] = field(default_factory=list)
    latest: int = -1
    latest_version: str = ''
    retrieval_attempts: set[object] = field(default_factory=set)
    retrieval_ids: dict[str, set[str]] = field(default_factory=dict)
    origins: dict[str, set[str]] = field(default_factory=dict)

    def copy(self) -> '_LedgerState':
        """A copy that reading does not share with this one."""
        return _LedgerState(
            sealed_errors=list(self.sealed_errors),
            regressions=list(self.regressions),
            latest=self.latest,
            latest_version=self.latest_version,
            retrieval_attempts=set(self.retrieval_attempts),
            retrieval_ids={session: set(ids) for session, ids in self.retrieval_ids.items()},
            origins={session: set(values) for session, values in self.origins.items()},
        )
        # end def

    # end class


@dataclass
class _CheckpointState:
    """What a checkpoint stands for, out of the caller's reach."""

    kind: str
    inputs: tuple[object, ...]
    chain: _ChainState
    ledger: _LedgerState | None
    # end class


# A checkpoint is a handle; its state is held here, so a caller cannot make one up.
_CHECKPOINT_STATES: 'weakref.WeakKeyDictionary[VerifyCheckpoint, _CheckpointState]' = weakref.WeakKeyDictionary()


def _comparable_inputs(
    expected_principal: object | None,
    expected_identity: ExpectedIdentity | None,
    countersignature_required: bool,
    countersignature_checker: CountersignatureChecker | None,
    signature_checker: SignatureChecker | None,
) -> tuple[object, ...]:
    """The inputs a checkpoint can be compared on; a verification goes on only under the same ones.

    The checkers themselves cannot be compared, but whether there is one can: a chain checked with one up to the
    checkpoint and without one after it would report what no verification of the whole chain reports.
    """
    identity = (
        None if expected_identity is None else (expected_identity.log_id, tuple(sorted(expected_identity.host_key_ids)))
    )
    return (
        expected_principal,
        identity,
        countersignature_required,
        countersignature_checker is not None,
        signature_checker is not None,
    )
    # end def


def _make_checkpoint(state: _CheckpointState) -> VerifyCheckpoint:
    """A checkpoint standing for `state`."""
    checkpoint = VerifyCheckpoint(count=state.chain.count, computed_digest=state.chain.prev_recomputed)
    _CHECKPOINT_STATES[checkpoint] = state
    return checkpoint
    # end def


def _resumed_state(checkpoint: VerifyCheckpoint | None, kind: str, inputs: tuple[object, ...]) -> _CheckpointState:
    """The state a verification goes on from: a copy, so the checkpoint it came from stays as it was.

    Raises:
        AmcpUsageError: The checkpoint was not returned by a verification, is the other function's, or was made
            under other out-of-band inputs.
    """
    if checkpoint is None:
        return _CheckpointState(
            kind=kind, inputs=inputs, chain=_ChainState(), ledger=_LedgerState() if kind == 'ledger' else None
        )
        # end if
    state = _CHECKPOINT_STATES.get(checkpoint) if isinstance(checkpoint, VerifyCheckpoint) else None
    if state is None:
        raise AmcpUsageError('resume_from must be the checkpoint a verification returned, not a made-up position')
        # end if
    if state.kind != kind:
        raise AmcpUsageError(f'resume_from is a checkpoint of verify_{state.kind}; go on with that function')
        # end if
    if state.inputs != inputs:
        raise AmcpUsageError('resume_from was made under other out-of-band inputs; verify the whole chain instead')
        # end if
    return _CheckpointState(
        kind=kind,
        inputs=inputs,
        chain=state.chain.copy(),
        ledger=None if state.ledger is None else state.ledger.copy(),
    )
    # end def


def verify_chain(
    records: list[SealedRecord],
    anchored_digest: str | None = None,
    *,
    adapter: RecordAdapter = DEFAULT_ADAPTER,
    expected_principal: object | None = None,
    countersignature_checker: CountersignatureChecker | None = None,
    signature_checker: SignatureChecker | None = None,
    expected_identity: ExpectedIdentity | None = None,
    countersignature_required: bool = False,
    resume_from: VerifyCheckpoint | None = None,
) -> VerifyReport:
    """Verify chain integrity alone, independent of the event vocabulary (§8.3).

    Checks sequence order, previous-hash linkage, record-hash recomputation, attempt/outcome
    correlation, the principal binding (when `expected_principal` is set), and (with `anchored_digest`)
    the anchored-digest compare. This is the tamper-evidence guarantee for any events sealed through
    `Ledger`; it never inspects the event schema.

    Args:
        records: The sealed records in append order (from a `Ledger` or reloaded storage).
        anchored_digest: An out-of-band anchored tail digest to compare against, if available (§8.3).
        adapter: How to read the correlation key and attempt flag from each sealed record. Defaults to
            a bare top-level a-MCP event; inject accessors to correlate records sealed inside an
            envelope (e.g. SEP-3004). A record whose `id_of` is None names no call and is exempt from
            attempt/outcome correlation.
        expected_principal: When set, every record's `adapter.principal_of` is compared against it
            as a value (§11.4); a mismatch, or an absent identity, is flagged as `principal-mismatch`.
            This is an SDK check, not an a-MCP anomaly: it detects a cross-partition transplant only
            when records are sealed inside an identity-binding envelope. None (default) skips it.
        countersignature_checker: Resolves a `host_key_id` and verifies a countersignature over the
            canonical host-assigned fields and `log_id` (§7.1). A record carrying none of the triple is
            uncountersigned, which is a state and not an anomaly (§5.2); one whose signature fails, or
            that carries part of the triple, is `host-signature-invalid`. Without a checker, records
            that do carry one are counted in `unchecked` (§11.4).
        signature_checker: Verifies a sealed Level-2 event's own `signature` against the key registry
            (§7.4). Optional for a pure ledger auditor (§10.6); without it, records carrying a
            `signature` are counted in `unchecked` rather than reported as verified (§11.4).
        expected_identity: The identity this partition is expected to hold, supplied out-of-band, for a
            deployment that binds identity by the countersignature (§10.10). A record whose `log_id`
            differs, whose `host_key_id` is outside the set, or which does not carry the whole triple
            is `principal-mismatch`, whether or not it can otherwise be validated. None skips the check.
        countersignature_required: The chain must be countersigned, supplied out-of-band (§11.4). An
            uncountersigned record is then `host-signature-invalid`: a storage-level attacker can strip
            a countersignature it cannot forge.
        resume_from: Go on from where an earlier verification of the same chain stopped: the `checkpoint` its
            report returned, with only the records sealed since in `records` (`seq` from its `count` on). The
            report is the one a verification of the whole chain from genesis would return. Pass the same
            adapter, checkers and out-of-band inputs as the verification that made it.

    Returns:
        A report; `ok` is True only when no issues were found. A record that cannot be canonicalized is
        reported `schema-invalid` and the chain is checked on either side of it; nothing raises.

    Raises:
        AmcpUsageError: `resume_from` was not returned by a `verify_chain`, or was made under other out-of-band
            inputs.
    """
    # §11.4 compares the expectation and the bound identity as values. A structured expectation would
    # be compared by value here and by identity in the TypeScript port, so two conforming verifiers
    # would return opposite verdicts on one ledger; §10.10 binds a single primitive, so it is refused.
    if expected_principal is not None and not isinstance(expected_principal, str | int | float | bool):
        raise ValueError(
            'the expected principal is compared as a value; reduce a structured identity to a primitive (§10.10, §11.4)'
        )
        # end if
    state = _resumed_state(
        resume_from,
        'chain',
        _comparable_inputs(
            expected_principal,
            expected_identity,
            countersignature_required,
            countersignature_checker,
            signature_checker,
        ),
    )
    report = _run_chain(
        records,
        state.chain,
        anchored_digest,
        adapter=adapter,
        expected_principal=expected_principal,
        countersignature_checker=countersignature_checker,
        signature_checker=signature_checker,
        expected_identity=expected_identity,
        countersignature_required=countersignature_required,
    )
    return _with_checkpoint(report, _make_checkpoint(state))
    # end def


def _with_checkpoint(report: VerifyReport, checkpoint: VerifyCheckpoint) -> VerifyReport:
    """`report` carrying `checkpoint`."""
    return VerifyReport(
        ok=report.ok,
        count=report.count,
        computed_digest=report.computed_digest,
        issues=report.issues,
        unchecked=report.unchecked,
        checkpoint=checkpoint,
    )
    # end def


def _run_chain(
    records: list[SealedRecord],
    state: _ChainState,
    anchored_digest: str | None,
    *,
    adapter: RecordAdapter,
    expected_principal: object | None,
    countersignature_checker: CountersignatureChecker | None,
    signature_checker: SignatureChecker | None,
    expected_identity: ExpectedIdentity | None,
    countersignature_required: bool,
) -> VerifyReport:
    """Read `records` on from `state`, which they advance, and report the whole chain read so far.

    Args:
        records: The records that continue the chain `state` has read: the first carries `seq` `state.count`.
        state: What the verification has read so far.
        anchored_digest: As `verify_chain`'s.
        adapter: As `verify_chain`'s.
        expected_principal: As `verify_chain`'s.
        countersignature_checker: As `verify_chain`'s.
        signature_checker: As `verify_chain`'s.
        expected_identity: As `verify_chain`'s.
        countersignature_required: As `verify_chain`'s.

    Returns:
        The report of the whole chain read so far, without its checkpoint.
    """
    issues = state.record_issues
    attempted_ids = state.attempted_ids
    numbered = state.numbered
    prev_recomputed = state.prev_recomputed
    countersignature_unchecked = state.countersignature_unchecked
    l2_unchecked = state.l2_unchecked
    offset = state.count

    for position, record in enumerate(records):
        index = offset + position
        event = record.event
        state.accounting.read(adapter.event_of(event))

        if record.seq != index:
            # Out-of-order rolls up to seq-gap (Tier-1); the direction is a Tier-2 detail.
            issues.append(VerifyIssue(seq=record.seq, kind=SEQ_GAP, detail=f'expected seq {index}, got {record.seq}'))
            # end if

        # Recompute from the record body against the recomputed prior link, not the stored one, so a
        # mutation cannot hide behind its own stored hashes. A broken previous_hash link surfaces as a
        # record-hash-mismatch (Tier-1); the "link" detail distinguishes it locally.
        hashable = True
        try:
            recomputed = compute_record_hash(event, record.seq, record.host_ts, prev_recomputed)
        except CanonicalizationError as error:
            # §11.4: a record that cannot be canonicalized is a finding, not a failure to verify. Its
            # stored hash is the only link the next record can be checked against, and the checks that
            # do not need its hash - the identity binding among them - still run on it.
            issues.append(VerifyIssue(seq=record.seq, kind=SCHEMA_INVALID, detail=f'not canonicalizable: {error}'))
            hashable = False
            recomputed = record.record_hash if isinstance(record.record_hash, str) else prev_recomputed
            # end try
        if hashable and record.previous_hash != prev_recomputed:
            issues.append(
                VerifyIssue(
                    seq=record.seq, kind=RECORD_HASH_MISMATCH, detail='previous_hash does not link to prior record'
                )
            )
            # end if
        if hashable and record.record_hash != recomputed:
            issues.append(
                VerifyIssue(seq=record.seq, kind=RECORD_HASH_MISMATCH, detail='stored record_hash != recomputed')
            )
            # end if

        # A record that names no call is not one half of a pair. An envelope may seal records that are not
        # tool calls at all - a prompt, a model's reasoning, a turn boundary - and their adapter returns
        # None here to say so. Correlating them would report every one of them as an outcome missing its
        # attempt, which is the check crying wolf on a chain that is intact.
        # An aborted outcome with no attempt before it is a sealed refusal, not an orphan (§7.2).
        inner = adapter.event_of(event)
        refusal = isinstance(inner, Mapping) and inner.get(fields.OUTCOME) == Outcome.ABORTED
        event_id = adapter.id_of(event)
        if event_id is not None:
            if adapter.is_attempt(event):
                attempted_ids.add(event_id)
            elif event_id not in attempted_ids and not refusal:
                issues.append(
                    VerifyIssue(
                        seq=record.seq,
                        kind=ORPHANED_OUTCOME,
                        detail=f'terminal outcome with no matching attempt, id={event_id}',
                    )
                )
                # end if
            # end if

        # §11.4: two sealed records numbered alike within one key and session - a replay the chain holds.
        inner_numbered = _numbered(inner) if isinstance(inner, Mapping) else None
        if inner_numbered is not None:
            if inner_numbered in numbered:
                key_id, session_id, signer_seq = inner_numbered
                issues.append(
                    VerifyIssue(
                        seq=record.seq,
                        kind=REPLAY_DETECTED,
                        detail=f'signer_seq {signer_seq} of key {key_id!r} in session {session_id} is sealed twice',
                    )
                )
                # end if
            numbered.add(inner_numbered)
            # end if

        # Per-record, fail-closed (an absent identity != the expected one): a valid chain transplanted
        # under the wrong principal passes hash + chain but fails this.
        if expected_principal is not None and adapter.principal_of(event) != expected_principal:
            issues.append(
                VerifyIssue(
                    seq=record.seq,
                    kind=PRINCIPAL_MISMATCH,
                    detail=f'record principal does not match expected {expected_principal!r}',
                )
            )
            # end if

        # §11.4 names the Level-2 re-verification it did not perform as well: this verifier checks the
        # chain, not the event signatures (§10.6 makes that optional), and an unchecked signature must
        # not read as a verified one.
        # Read through the adapter: a record sealed inside an envelope (e.g. SEP-3004) keeps the a-MCP
        # event, and its signature, inside it, so a top-level lookup would miss exactly the deployment
        # §10.10 recommends and report a complete verification of signatures nobody checked.
        signed = hashable and isinstance(inner, Mapping) and inner.get(fields.SIGNATURE) is not None
        if signed and signature_checker is None:
            l2_unchecked = True
        elif isinstance(inner, Mapping) and signed and signature_checker is not None:
            if outside_canonical_domain(inner) or not signature_checker(inner):
                issues.append(
                    VerifyIssue(seq=record.seq, kind=SIGNATURE_INVALID, detail='event signature does not verify')
                )
                # end if
            # end if

        # Countersignature determination (§11.4): by the signature alone, never inferred from another field.
        triple = (record.host_signature, record.host_key_id, record.log_id)
        present = sum(value is not None for value in triple)
        if present == 0 and countersignature_required:
            issues.append(
                VerifyIssue(
                    seq=record.seq,
                    kind=HOST_SIGNATURE_INVALID,
                    detail='uncountersigned, where the chain must be countersigned',
                )
            )
        elif present not in (0, _TRIPLE_SIZE):
            # §7.1 keeps the three together, and the response schema enforces it on the wire - but a
            # stored record is not schema-checked, so a partial triple reaches a verifier and
            # establishes nothing. Silently ignoring it would be neither a check nor a report.
            issues.append(
                VerifyIssue(
                    seq=record.seq,
                    kind=HOST_SIGNATURE_INVALID,
                    detail='host_signature, host_key_id, and log_id must appear together or not at all',
                )
            )
        elif (
            hashable
            and record.host_signature is not None
            and record.host_key_id is not None
            and record.log_id is not None
        ):
            if countersignature_checker is None:
                countersignature_unchecked = True
            else:
                try:
                    payload: bytes | None = countersignature_payload(
                        record.seq, record.host_ts, record.log_id, record.previous_hash, record.record_hash
                    )
                except CanonicalizationError:
                    payload = None
                    # end try
                if payload is None or not countersignature_checker(record.host_key_id, record.host_signature, payload):
                    issues.append(
                        VerifyIssue(
                            seq=record.seq,
                            kind=HOST_SIGNATURE_INVALID,
                            detail=f'countersignature does not verify for host_key_id {record.host_key_id!r}',
                        )
                    )
                    # end if
                # end if
            # end if

        # §10.10: identity bound by the countersignature's `log_id` and key, against an out-of-band
        # expectation. A record without the whole triple carries no binding, and fails closed.
        if expected_identity is not None:
            mismatch = _identity_mismatch(record, present, expected_identity)
            if mismatch is not None:
                issues.append(VerifyIssue(seq=record.seq, kind=PRINCIPAL_MISMATCH, detail=mismatch))
                # end if
            # end if

        prev_recomputed = recomputed
        # end for
    state.prev_recomputed = prev_recomputed
    state.countersignature_unchecked = countersignature_unchecked
    state.l2_unchecked = l2_unchecked
    state.count = offset + len(records)

    # §11.4: a `signer_seq` missing within one key's sequence in one session, and not accounted for by
    # a sealed refusal, may mark a suppressed event. It is computable from the records alone - no
    # registry - so a verifier that omits it is silently dropping the one suppression signal the ledger
    # carries.
    whole = list(issues)
    for gap in state.accounting.unaccounted():
        whole.append(
            VerifyIssue(
                seq=None,
                kind=SIGNER_SEQ_GAP,
                detail=(
                    f'signer_seq {gap.first}..{gap.last} of key {gap.key_id!r} in session {gap.session_id} is missing'
                ),
            )
        )
        # end for

    computed_digest = prev_recomputed
    if anchored_digest is not None and anchored_digest != computed_digest:
        whole.append(
            VerifyIssue(
                seq=None, kind=DIGEST_MISMATCH, detail=f'anchored {anchored_digest} != computed {computed_digest}'
            )
        )
        # end if

    unchecked = tuple(
        name
        for name, applicable in (('countersignature', countersignature_unchecked), ('level-2-signature', l2_unchecked))
        if applicable
    )
    return VerifyReport(
        ok=len(whole) == 0,
        count=state.count,
        computed_digest=computed_digest,
        issues=whole,
        unchecked=unchecked,
    )
    # end def


def verify_ledger(
    records: list[SealedRecord],
    anchored_digest: str | None = None,
    *,
    adapter: RecordAdapter = DEFAULT_ADAPTER,
    expected_principal: object | None = None,
    countersignature_checker: CountersignatureChecker | None = None,
    signature_checker: SignatureChecker | None = None,
    expected_identity: ExpectedIdentity | None = None,
    countersignature_required: bool = False,
    resume_from: VerifyCheckpoint | None = None,
) -> VerifyReport:
    """Verify chain integrity and A-MCP event-schema conformance (§8.3 + §7.1).

    `verify_chain` followed by a per-record schema check: a record whose embedded event is not a valid
    A-MCP event is flagged `schema-invalid`. The check is read-lenient on `spec_version` (any published
    version, not only the current one), so a chain sealed under an earlier version still verifies - its
    bytes are immutable evidence. For valid A-MCP events the result is identical to `verify_chain`.

    Args:
        records: The sealed records in append order (from a `Ledger` or reloaded storage).
        anchored_digest: An out-of-band anchored tail digest to compare against, if available (§8.3).
        adapter: How to read the correlation fields and extract the embedded a-MCP event. Defaults to a
            bare top-level a-MCP event; inject `event_of` to schema-check an event sealed inside an
            envelope (e.g. SEP-3004).
        expected_principal: When set, each record's `adapter.principal_of` is compared against it, else
            `principal-mismatch` (an SDK check); forwarded to `verify_chain`.
        countersignature_checker: Forwarded to `verify_chain`.
        signature_checker: Forwarded to `verify_chain`.
        expected_identity: Forwarded to `verify_chain`.
        countersignature_required: Forwarded to `verify_chain`.
        resume_from: As `verify_chain`'s, for a checkpoint a `verify_ledger` returned.

    Returns:
        A report; `ok` is True only when no issues were found.

    Raises:
        AmcpUsageError: `resume_from` was not returned by a `verify_ledger`, or was made under other out-of-band
            inputs.
    """
    if expected_principal is not None and not isinstance(expected_principal, str | int | float | bool):
        raise ValueError(
            'the expected principal is compared as a value; reduce a structured identity to a primitive (§10.10, §11.4)'
        )
        # end if
    state = _resumed_state(
        resume_from,
        'ledger',
        _comparable_inputs(
            expected_principal,
            expected_identity,
            countersignature_required,
            countersignature_checker,
            signature_checker,
        ),
    )
    ledger = state.ledger if state.ledger is not None else _LedgerState()
    state.ledger = ledger
    report = _run_chain(
        records,
        state.chain,
        anchored_digest,
        adapter=adapter,
        expected_principal=expected_principal,
        countersignature_checker=countersignature_checker,
        signature_checker=signature_checker,
        expected_identity=expected_identity,
        countersignature_required=countersignature_required,
    )
    # Every record's own error is kept, and those of a `seq` the chain already reported are left out only now: a
    # record sealed after the checkpoint may claim the `seq` of one before it.
    ledger.sealed_errors.extend(
        VerifyIssue(seq=record.seq, kind=SCHEMA_INVALID, detail=error)
        for record in records
        if (error := _sealed_error(adapter.event_of(record.event))) is not None
    )
    for record in records:
        _read_version(ledger, record, adapter)
        _read_retrieval(ledger, record, adapter)
        # end for
    checkpoint = _make_checkpoint(state)
    already = {issue.seq for issue in report.issues if issue.kind == SCHEMA_INVALID}
    sealed = [issue for issue in ledger.sealed_errors if issue.seq not in already]
    schema_issues = [*sealed, *ledger.regressions, *_retrieval_issues(ledger)]
    if not schema_issues:
        return _with_checkpoint(report, checkpoint)
        # end if
    return VerifyReport(
        ok=False,
        count=report.count,
        computed_digest=report.computed_digest,
        issues=[*report.issues, *schema_issues],
        unchecked=report.unchecked,
        checkpoint=checkpoint,
    )
    # end def


def _read_version(ledger: _LedgerState, record: SealedRecord, adapter: RecordAdapter) -> None:
    """Report the record if it is of an earlier `spec_version` than one sealed before it (§11.4).

    No conforming host seals it (§4 pins `spec_version`), so only a rewrite places it there.

    Args:
        ledger: What the verification has read so far, which the record advances.
        record: The next sealed record.
        adapter: Extracts the embedded a-MCP event of the record.
    """
    inner = adapter.event_of(record.event)
    version = inner.get(fields.SPEC_VERSION) if isinstance(inner, Mapping) else None
    rank = _VERSION_RANK.get(version) if isinstance(version, str) else None
    if rank is None:
        return
        # end if
    if rank < ledger.latest:
        ledger.regressions.append(
            VerifyIssue(
                seq=record.seq,
                kind=SCHEMA_INVALID,
                detail=f'{version} sealed after a record of {ledger.latest_version} (versions do not go backwards)',
            )
        )
    else:
        ledger.latest, ledger.latest_version = rank, str(version)
        # end if
    # end def


def _read_retrieval(ledger: _LedgerState, record: SealedRecord, adapter: RecordAdapter) -> None:
    """Read one record into the per-session retrieval checks (§11.4).

    Counted over attempts and the outcomes that correlate to a sealed attempt, since an aborted outcome with
    none accounts for a refusal (§7.2).

    Args:
        ledger: What the verification has read so far, which the record advances.
        record: The next sealed record.
        adapter: Reads the record's correlation key, attempt flag, and embedded a-MCP event.
    """
    key = adapter.id_of(record.event)
    if adapter.is_attempt(record.event):
        ledger.retrieval_attempts.add(key)
    elif key not in ledger.retrieval_attempts:
        return
        # end if
    inner = adapter.event_of(record.event)
    if not isinstance(inner, Mapping):
        return
        # end if
    origin = inner.get(fields.ORIGIN)
    session_id = inner.get(fields.SESSION_ID)
    if not isinstance(origin, str) or not isinstance(session_id, str):
        return
        # end if
    ledger.retrieval_ids.setdefault(session_id, set()).add(str(inner.get(fields.ID)))
    ledger.origins.setdefault(session_id, set()).add(origin)
    # end def


def _retrieval_issues(ledger: _LedgerState) -> list[VerifyIssue]:
    """The per-session retrieval findings of what has been read (§11.4).

    A session holding more than one retrieval attempt id, or more than one `origin`, is `replay-detected`.
    Whether a session was a read's is not in the ledger.

    Args:
        ledger: What the verification has read so far.

    Returns:
        One `replay-detected` issue per condition per session, in session order.
    """
    issues: list[VerifyIssue] = []
    for session_id in sorted(ledger.retrieval_ids):
        if len(ledger.retrieval_ids[session_id]) > 1:
            issues.append(
                VerifyIssue(seq=None, kind=REPLAY_DETECTED, detail=f'session {session_id}: more than one retrieval')
            )
            # end if
        if len(ledger.origins[session_id]) > 1:
            issues.append(
                VerifyIssue(seq=None, kind=REPLAY_DETECTED, detail=f'session {session_id}: more than one origin')
            )
            # end if
        # end for
    return issues
    # end def


def _identity_mismatch(record: SealedRecord, present: int, expected: ExpectedIdentity) -> str | None:
    """Why a record's bound identity does not match the expectation, or None when it does (§10.10).

    Args:
        record: The sealed record.
        present: How many members of the countersignature triple it carries.
        expected: The out-of-band expectation.

    Returns:
        A diagnostic detail, or None.
    """
    wanted = f'{expected.log_id!r} under {sorted(expected.host_key_ids)}'
    if present != _TRIPLE_SIZE:
        return f'no countersignature binds the record; expected {wanted}'
        # end if
    if record.log_id != expected.log_id:
        return f'record log_id {record.log_id!r} does not bind the expected {wanted}'
        # end if
    if record.host_key_id not in expected.host_key_ids:
        return f'record host_key_id {record.host_key_id!r} does not bind the expected {wanted}'
        # end if
    return None
    # end def


def _sealed_error(event: object) -> str | None:
    """The first reason a sealed event is not a valid event of its own version, or None (§11.4)."""
    error = first_sealed_validation_error(event)
    if error is None and outside_canonical_domain(event):
        return 'a value is outside the canonicalization domain (§8.1)'
        # end if
    return error
    # end def


_CHECKPOINT_FORMAT = 'auditable-mcp-checkpoint/1'
# An int as this SDK writes one: decimal, no leading zero, within what `int()` reads without a digit limit.
_INTEGER = re.compile(r'-?(0|[1-9][0-9]{0,4000})', re.ASCII)
_CHECKPOINT_SDK = f'auditable-mcp-sdk-python@{VERSION}'


class CheckpointRefused(AmcpUsageError):
    """A checkpoint refused on export or import.

    Not one a verification returned, written by another SDK or version, under another context, or not of the form
    this SDK writes. A caller that meets it verifies the chain from genesis.
    """

    # end class


def _value_out(value: object, where: str) -> object:
    """A value as tagged JSON that reads back to one of the same type and equality, or refused.

    Raises:
        CheckpointRefused: The value is of a type, or a float, JSON cannot give back alike.
    """
    if value is None:
        return {'n': None}
        # end if
    if isinstance(value, bool):
        return {'b': value}
        # end if
    if isinstance(value, int):
        return {'i': str(value)}
        # end if
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            raise CheckpointRefused(f'{where} is a float JSON cannot hold')
            # end if
        return {'f': value}
        # end if
    if isinstance(value, str):
        return {'s': value}
        # end if
    if isinstance(value, tuple):
        return {'t': [_value_out(item, where) for item in value]}
        # end if
    raise CheckpointRefused(f'{where} is a {type(value).__name__}, which a checkpoint cannot carry')
    # end def


def _value_in(written: object, where: str) -> object:
    """A value `_value_out` wrote, read back.

    Raises:
        CheckpointRefused: It is not of the form `_value_out` writes.
    """
    if isinstance(written, dict) and len(written) == 1:
        ((tag, value),) = written.items()
        if tag == 'n' and value is None:
            return None
            # end if
        if tag == 'b' and isinstance(value, bool):
            return value
            # end if
        if tag == 'i' and isinstance(value, str) and _INTEGER.fullmatch(value):
            return int(value)
            # end if
        if tag == 'f' and isinstance(value, (int, float)) and not isinstance(value, bool):
            number = float(value)
            if math.isfinite(number):
                return number
                # end if
            # end if
        if tag == 's' and isinstance(value, str):
            return value
            # end if
        if tag == 't' and isinstance(value, list):
            return tuple(_value_in(item, where) for item in value)
            # end if
        # end if
    raise CheckpointRefused(f'{where} is not of the form this SDK writes')
    # end def


def _set_out(values: Iterable[object], where: str) -> list[object]:
    """A set as tagged values, in an order that does not depend on the process."""
    return sorted((_value_out(value, where) for value in values), key=lambda item: json.dumps(item, sort_keys=True))
    # end def


def _list_in(written: object, where: str) -> list[object]:
    if not isinstance(written, list):
        raise CheckpointRefused(f'{where} is not an array')
        # end if
    return written
    # end def


def _object_in(written: object, where: str) -> dict[str, object]:
    if not isinstance(written, dict):
        raise CheckpointRefused(f'{where} is not an object')
        # end if
    return written
    # end def


def _typed(value: object, kind: type | tuple[type, ...], where: str) -> object:
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise CheckpointRefused(f'{where} is not of the form this SDK writes')
        # end if
    return value
    # end def


def _issues_out(issues: list[VerifyIssue], where: str) -> list[object]:
    return [
        {
            'seq': _value_out(issue.seq, where),
            'kind': _value_out(issue.kind, where),
            'detail': _value_out(issue.detail, where),
        }
        for issue in issues
    ]
    # end def


def _issues_in(written: object, where: str) -> list[VerifyIssue]:
    issues: list[VerifyIssue] = []
    for item in _list_in(written, where):
        issue = _object_in(item, where)
        issues.append(
            VerifyIssue(
                seq=_value_in(issue.get('seq'), where),  # type: ignore[arg-type]
                kind=cast(str, _typed(_value_in(issue.get('kind'), where), str, where)),
                detail=cast(str, _typed(_value_in(issue.get('detail'), where), str, where)),
            )
        )
        # end for
    return issues
    # end def


def _by_session_out(mapping: dict[str, set[str]], where: str) -> list[object]:
    return [[_value_out(session, where), _set_out(values, where)] for session, values in mapping.items()]
    # end def


def _by_session_in(written: object, where: str) -> dict[str, set[str]]:
    mapping: dict[str, set[str]] = {}
    for item in _list_in(written, where):
        pair = _list_in(item, where)
        if len(pair) != 2:
            raise CheckpointRefused(f'{where} is not a list of pairs')
            # end if
        mapping[_value_in(pair[0], where)] = {_value_in(value, where) for value in _list_in(pair[1], where)}  # type: ignore[index,misc]
        # end for
    return mapping
    # end def


def _state_out(state: _CheckpointState) -> dict[str, object]:
    chain = state.chain
    ledger = state.ledger
    return {
        'chain': {
            'count': chain.count,
            'prev_recomputed': _value_out(chain.prev_recomputed, 'the computed digest'),
            'attempted_ids': _set_out(chain.attempted_ids, 'an attempt'),
            'numbered': _set_out(chain.numbered, 'a signer_seq sealed'),
            'countersignature_unchecked': chain.countersignature_unchecked,
            'l2_unchecked': chain.l2_unchecked,
            'record_issues': _issues_out(chain.record_issues, 'a finding'),
            'accounting': {
                'sealed_attempts': _set_out(chain.accounting.sealed_attempts, 'an attempt'),
                'groups': [
                    [
                        _value_out(group, 'the signer_seq accounting'),
                        [_value_out(entry, 'the signer_seq accounting') for entry in values],
                    ]
                    for group, values in chain.accounting.groups.items()
                ],
            },
        },
        'ledger': None
        if ledger is None
        else {
            'sealed_errors': _issues_out(ledger.sealed_errors, 'a finding'),
            'regressions': _issues_out(ledger.regressions, 'a finding'),
            'latest': ledger.latest,
            'latest_version': ledger.latest_version,
            'retrieval_attempts': _set_out(ledger.retrieval_attempts, 'a retrieval attempt'),
            'retrieval_ids': _by_session_out(ledger.retrieval_ids, 'a retrieval id'),
            'origins': _by_session_out(ledger.origins, 'a retrieval origin'),
        },
    }
    # end def


def _chain_in(written: object) -> _ChainState:
    chain = _object_in(written, 'state.chain')
    accounting = _object_in(chain.get('accounting'), 'state.chain.accounting')
    count = _typed(chain.get('count'), int, 'state.chain.count')
    if not 0 <= count <= MAX_SAFE_INTEGER:  # type: ignore[operator]
        raise CheckpointRefused('state.chain.count is not a count')
        # end if
    groups: dict[tuple[str, str], list[tuple[int, bool]]] = {}
    for item in _list_in(accounting.get('groups'), 'state.chain.accounting.groups'):
        pair = _list_in(item, 'state.chain.accounting.groups')
        if len(pair) != 2:
            raise CheckpointRefused('state.chain.accounting.groups is not a list of pairs')
            # end if
        group = _value_in(pair[0], 'a group')
        if not (isinstance(group, tuple) and len(group) == 2 and all(isinstance(part, str) for part in group)):
            raise CheckpointRefused('a group of the signer_seq accounting is not a key and a session')
            # end if
        entries: list[tuple[int, bool]] = []
        for written_entry in _list_in(pair[1], 'a group'):
            entry = _value_in(written_entry, 'a group entry')
            if not (
                isinstance(entry, tuple)
                and len(entry) == 2
                and type(entry[0]) is int
                and entry[0] >= 0
                and isinstance(entry[1], bool)
            ):
                raise CheckpointRefused('an entry of the signer_seq accounting is not a signer_seq and a refusal')
                # end if
            entries.append(cast(tuple[int, bool], entry))
            # end for
        groups[cast(tuple[str, str], group)] = entries
        # end for
    return _ChainState(
        count=count,  # type: ignore[arg-type]
        prev_recomputed=cast(
            str,
            _typed(
                _value_in(chain.get('prev_recomputed'), 'state.chain.prev_recomputed'),
                str,
                'state.chain.prev_recomputed',
            ),
        ),
        attempted_ids={_value_in(item, 'an attempt') for item in _list_in(chain.get('attempted_ids'), 'attempted_ids')},
        numbered={_value_in(item, 'a signer_seq sealed') for item in _list_in(chain.get('numbered'), 'numbered')},  # type: ignore[misc]
        countersignature_unchecked=_typed(chain.get('countersignature_unchecked'), bool, 'countersignature_unchecked'),  # type: ignore[arg-type]
        l2_unchecked=_typed(chain.get('l2_unchecked'), bool, 'l2_unchecked'),  # type: ignore[arg-type]
        record_issues=_issues_in(chain.get('record_issues'), 'state.chain.record_issues'),
        accounting=_Accounting(
            sealed_attempts={
                _value_in(item, 'an attempt')  # type: ignore[misc]
                for item in _list_in(accounting.get('sealed_attempts'), 'sealed_attempts')
            },
            groups=groups,
        ),
    )
    # end def


def _ledger_in(written: object) -> _LedgerState | None:
    if written is None:
        return None
        # end if
    ledger = _object_in(written, 'state.ledger')
    latest = _typed(ledger.get('latest'), int, 'state.ledger.latest')
    return _LedgerState(
        sealed_errors=_issues_in(ledger.get('sealed_errors'), 'state.ledger.sealed_errors'),
        regressions=_issues_in(ledger.get('regressions'), 'state.ledger.regressions'),
        latest=latest,  # type: ignore[arg-type]
        latest_version=_typed(ledger.get('latest_version'), str, 'state.ledger.latest_version'),  # type: ignore[arg-type]
        retrieval_attempts={
            _value_in(item, 'a retrieval attempt')
            for item in _list_in(ledger.get('retrieval_attempts'), 'retrieval_attempts')
        },
        retrieval_ids=_by_session_in(ledger.get('retrieval_ids'), 'state.ledger.retrieval_ids'),
        origins=_by_session_in(ledger.get('origins'), 'state.ledger.origins'),
    )
    # end def


def _context_of(context: object) -> str:
    if not isinstance(context, str) or not context:
        raise CheckpointRefused('a checkpoint is exported and imported under a context, a non-empty string')
        # end if
    return context
    # end def


def export_checkpoint(checkpoint: VerifyCheckpoint, *, context: str) -> str:
    """Write a checkpoint `verify_chain` or `verify_ledger` returned as text.

    The text is kept outside this process and read back by `import_checkpoint` in a process running this same SDK
    version. It is this SDK's own: another SDK, language or version refuses it, since what a checkpoint carries is
    how this version's checks stood, and going on from another's would report what no verification of the whole
    chain reports. It holds the findings so far and the attempts read, so it grows with the chain.

    Args:
        checkpoint: A checkpoint a verification returned.
        context: What the checkpoint is of, as the caller names it (the chain's partition, the adapter's version):
            an import must name it alike. It tells one chain's checkpoint from another's; it is stored as written
            and defends nothing.

    Returns:
        The checkpoint as text.

    Raises:
        CheckpointRefused: `checkpoint` is not one a verification returned, `context` is empty, or the state holds a
            value JSON cannot give back alike (a non-finite float, an attempt id the adapter gave of another type).
    """
    state = _CHECKPOINT_STATES.get(checkpoint) if isinstance(checkpoint, VerifyCheckpoint) else None
    if state is None:
        raise CheckpointRefused('only a checkpoint a verification returned is exported')
        # end if
    return json.dumps(
        {
            'format': _CHECKPOINT_FORMAT,
            'sdk': _CHECKPOINT_SDK,
            'kind': state.kind,
            'context': _context_of(context),
            'inputs': _value_out(state.inputs, 'the out-of-band inputs'),
            'count': state.chain.count,
            'computedDigest': _value_out(state.chain.prev_recomputed, 'the computed digest'),
            'state': _state_out(state),
        },
        separators=(',', ':'),
        allow_nan=False,
    )
    # end def


def import_checkpoint(serialized: str, *, trust_storage: Literal[True], context: str) -> VerifyCheckpoint:
    """Read a checkpoint `export_checkpoint` wrote back, as one to pass as `resume_from`.

    Going on from it reports what going on from the checkpoint that was exported would. The caller vouches for where
    it was kept: nothing in the text proves this verifier computed it, so whoever can write that store can make it
    say anything, and the store needs the protection a §8.3 anchor needs. An older checkpoint is safe, and costs only
    the records verified again. A ledger cut back past the checkpoint is the caller's to tell from its tail: verify
    the whole chain with the checkpoint's `computed_digest` as `anchored_digest`, and the cut is reported as
    `digest-mismatch` (§8.3).

    Args:
        serialized: Text `export_checkpoint` wrote.
        trust_storage: True: the caller trusts where the text was kept as it trusts this verifier's memory.
        context: As named when it was exported.

    Returns:
        A checkpoint to pass as `resume_from`.

    Raises:
        CheckpointRefused: `trust_storage` is not True, `context` differs or is empty, or the text was not written by
            `export_checkpoint` of this SDK version.
    """
    try:
        return _checkpoint_from(serialized, trust_storage, context)
    except CheckpointRefused:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError) as error:
        # A text nested past what the interpreter can walk, or otherwise not of this SDK's form.
        raise CheckpointRefused(f'a checkpoint does not read back: {type(error).__name__}') from error
        # end try
    # end def


def _checkpoint_from(serialized: str, trust_storage: object, context: str) -> VerifyCheckpoint:
    """What `import_checkpoint` answers, read from the text; a failure other than a refusal is the caller's to wrap."""
    if trust_storage is not True:
        raise CheckpointRefused('a checkpoint is imported only when the caller trusts its storage (trust_storage=True)')
        # end if
    expected_context = _context_of(context)
    if not isinstance(serialized, str):
        raise CheckpointRefused('a checkpoint is text')
        # end if
    try:
        parsed = json.loads(serialized, parse_constant=_refuse_constant)
    except ValueError as error:
        raise CheckpointRefused('a checkpoint is not JSON') from error
        # end try
    written = _object_in(parsed, 'a checkpoint')
    if written.get('format') != _CHECKPOINT_FORMAT:
        raise CheckpointRefused(f'a checkpoint of format {written.get("format")!r} is not one this SDK reads')
        # end if
    if written.get('sdk') != _CHECKPOINT_SDK:
        raise CheckpointRefused(f'a checkpoint written by {written.get("sdk")!r} is read back only by that SDK')
        # end if
    kind = written.get('kind')
    if kind not in ('chain', 'ledger'):
        raise CheckpointRefused('a checkpoint is of verify_chain or of verify_ledger')
        # end if
    if written.get('context') != expected_context:
        raise CheckpointRefused('a checkpoint is imported under the context it was exported under')
        # end if
    state = _object_in(written.get('state'), 'state')
    chain = _chain_in(state.get('chain'))
    ledger = _ledger_in(state.get('ledger'))
    if (kind == 'ledger') != (ledger is not None):
        raise CheckpointRefused('a checkpoint of verify_ledger carries the ledger state, and only that one')
        # end if
    if written.get('count') != chain.count or written.get('computedDigest') != _value_out(
        chain.prev_recomputed, 'the computed digest'
    ):
        raise CheckpointRefused('a checkpoint does not say the count and digest its state holds')
        # end if
    inputs = _value_in(written.get('inputs'), 'inputs')
    if not isinstance(inputs, tuple):
        raise CheckpointRefused('inputs is not of the form this SDK writes')
        # end if
    return _make_checkpoint(_CheckpointState(kind=kind, inputs=inputs, chain=chain, ledger=ledger))
    # end def


def _refuse_constant(name: str) -> object:
    """NaN and the infinities, which this SDK never writes.

    Raises:
        CheckpointRefused: Always.
    """
    raise CheckpointRefused(f'a checkpoint holds {name}, which this SDK never writes')
    # end def
