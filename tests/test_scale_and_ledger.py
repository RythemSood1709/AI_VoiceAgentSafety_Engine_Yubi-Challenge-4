"""System-level invariant proofs: parallel determinism, cryptographic tamper detection, fleet breaker."""

from __future__ import annotations

from dataclasses import replace

from aegis_voice.audit_ledger import verify_sealed_chain
from aegis_voice.engine import VerificationEngine
from aegis_voice.simulator import generate_workload


def test_parallel_vs_single_worker_exact_cryptographic_determinism() -> None:
    calls = generate_workload(num_calls=2500, seed=99)
    verdicts_1, summary_1 = VerificationEngine(workers=1).run_batch(calls)
    verdicts_2, summary_2 = VerificationEngine(workers=2).run_batch(calls)

    assert summary_1.ledger_verified is True
    assert summary_2.ledger_verified is True
    assert summary_1.ledger_head_hash == summary_2.ledger_head_hash
    assert summary_1.invariant_counts == summary_2.invariant_counts
    assert len(verdicts_1) == len(verdicts_2) == 2500


def test_ledger_tamper_detection_invariant() -> None:
    calls = generate_workload(num_calls=100, seed=7)
    verdicts, _ = VerificationEngine(workers=1).run_batch(calls)

    ok, _ = verify_sealed_chain(verdicts)
    assert ok is True

    # Mutate a single verdict's risk score post-sealing
    tampered = list(verdicts)
    tampered[50] = replace(tampered[50], risk_score=0.0)
    ok_after, reason = verify_sealed_chain(tampered)
    assert ok_after is False
    assert "Tampered payload hash" in reason


def test_fleet_circuit_breaker_trips_only_on_canary_regression() -> None:
    calls = generate_workload(num_calls=3000, seed=42)
    _, summary = VerificationEngine(workers=2).run_batch(calls)

    status_by_version = {s.agent_version: s for s in summary.fleet_statuses}
    assert status_by_version["voice-agent-v2.4-stable"].circuit_breaker_tripped is False
    assert status_by_version["voice-agent-v2.5-canary"].circuit_breaker_tripped is True
    assert summary.detection_recall == 1.0
    assert summary.detection_precision is not None and summary.detection_precision >= 0.99