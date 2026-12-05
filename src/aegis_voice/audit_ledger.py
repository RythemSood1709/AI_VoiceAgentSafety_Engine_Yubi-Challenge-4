"""Tamper-evident SHA-256 hash-chained audit ledger for regulatory compliance."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Iterable

from aegis_voice.models import AuditVerdict

GENESIS_HASH = "0" * 64


def _canonical_payload(verdict: AuditVerdict, prev_hash: str) -> str:
    payload = {
        "prev_hash": prev_hash,
        "call_id": verdict.call_id,
        "agent_version": verdict.agent_version,
        "passed": verdict.passed,
        "risk_score": verdict.risk_score,
        "action": verdict.action.value,
        "violations": [
            {
                "invariant_id": v.invariant_id,
                "category": v.category,
                "severity": v.severity.value,
                "turn_id": v.turn_id,
            }
            for v in verdict.violations
        ],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def seal_verdicts(verdicts: list[AuditVerdict]) -> tuple[list[AuditVerdict], str]:
    """Deterministically sort by call_id and chain SHA-256 hashes across all verdicts."""
    ordered = sorted(verdicts, key=lambda v: v.call_id)
    prev_hash = GENESIS_HASH
    sealed: list[AuditVerdict] = []

    for verdict in ordered:
        digest = hashlib.sha256(_canonical_payload(verdict, prev_hash).encode("utf-8")).hexdigest()
        sealed_verdict = replace(verdict, prev_hash=prev_hash, record_hash=digest)
        sealed.append(sealed_verdict)
        prev_hash = digest

    return sealed, prev_hash


def verify_sealed_chain(verdicts: Iterable[AuditVerdict]) -> tuple[bool, str]:
    """Verify unbroken cryptographic continuity across the entire audit ledger."""
    expected_prev = GENESIS_HASH
    count = 0
    for idx, verdict in enumerate(verdicts):
        if verdict.prev_hash != expected_prev:
            return False, f"Broken chain link at index {idx} (call_id={verdict.call_id})"
        recomputed = hashlib.sha256(_canonical_payload(verdict, expected_prev).encode("utf-8")).hexdigest()
        if verdict.record_hash != recomputed:
            return False, f"Tampered payload hash at index {idx} (call_id={verdict.call_id})"
        expected_prev = verdict.record_hash
        count += 1
    return True, f"Verified {count} chained records intact (head={expected_prev[:16]}...)"