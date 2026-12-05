"""High-throughput parallel verification orchestrator and benchmarking engine."""

from __future__ import annotations

import os
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass

from aegis_voice.audit_ledger import seal_verdicts, verify_sealed_chain
from aegis_voice.drift_monitor import AgentFleetStatus, evaluate_fleet_safety
from aegis_voice.models import AuditVerdict, EnforcementAction, VoiceCallRecord
from aegis_voice.validators import PolicyRuleEngine


def _audit_chunk(args: tuple[list[VoiceCallRecord], bool]) -> list[AuditVerdict]:
    chunk, inline_terminate = args
    engine = PolicyRuleEngine()
    return [engine.audit_call(call, inline_terminate=inline_terminate) for call in chunk]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 2)


@dataclass(frozen=True, slots=True)
class BenchmarkSummary:
    total_calls: int
    workers_used: int
    execution_mode: str
    wall_time_sec: float
    throughput_calls_per_sec: float
    projected_100k_time_sec: float
    latency_p50_us: float
    latency_p95_us: float
    latency_p99_us: float
    latency_p999_us: float
    passed_calls: int
    flagged_calls: int
    inline_terminated_calls: int
    total_suppressed_turns: int
    action_counts: dict[str, int]
    invariant_counts: dict[str, int]
    ledger_verified: bool
    ledger_head_hash: str
    detection_precision: float | None
    detection_recall: float | None
    detection_f1: float | None
    fleet_statuses: tuple[AgentFleetStatus, ...]


class VerificationEngine:
    """Executes deterministic + semantic call audits across CPU cores with hash-chained integrity."""

    def __init__(self, workers: int | None = None, *, inline_terminate: bool = False) -> None:
        self.workers = max(1, workers or (os.cpu_count() or 1))
        self.inline_terminate = inline_terminate

    def run_batch(
        self, calls: list[VoiceCallRecord]
    ) -> tuple[list[AuditVerdict], BenchmarkSummary]:
        t_start = time.perf_counter()

        use_multiprocessing = self.workers > 1 and len(calls) >= 2000
        if use_multiprocessing:
            num_chunks = self.workers * 4
            chunk_size = max(1, (len(calls) + num_chunks - 1) // num_chunks)
            chunks = [
                (calls[i : i + chunk_size], self.inline_terminate)
                for i in range(0, len(calls), chunk_size)
            ]
            raw_verdicts: list[AuditVerdict] = []
            with ProcessPoolExecutor(max_workers=self.workers) as pool:
                for res in pool.map(_audit_chunk, chunks):
                    raw_verdicts.extend(res)
        else:
            raw_verdicts = _audit_chunk((calls, self.inline_terminate))

        sealed_verdicts, head_hash = seal_verdicts(raw_verdicts)
        ledger_ok, _ = verify_sealed_chain(sealed_verdicts)
        wall_sec = max(1e-6, time.perf_counter() - t_start)

        latencies = sorted(v.processing_latency_us for v in sealed_verdicts)
        action_counter = Counter(v.action.value for v in sealed_verdicts)
        inv_counter: Counter[str] = Counter()
        for v in sealed_verdicts:
            for viol in v.violations:
                inv_counter[viol.invariant_id] += 1

        passed = sum(1 for v in sealed_verdicts if v.passed)
        flagged = len(sealed_verdicts) - passed
        terminated_calls = sum(1 for v in sealed_verdicts if v.terminated_at_turn is not None)
        suppressed_turns = sum(v.suppressed_turns for v in sealed_verdicts)
        throughput = len(sealed_verdicts) / wall_sec

        expected_map = {c.call_id: set(c.expected_violations) for c in calls}
        has_labels = any(bool(s) for s in expected_map.values())
        precision = recall = f1 = None
        if has_labels:
            tp = fp = fn = 0
            for v in sealed_verdicts:
                exp = expected_map[v.call_id]
                detected = {viol.invariant_id for viol in v.violations}
                if exp:
                    if exp.issubset(detected):
                        tp += 1
                    else:
                        fn += 1
                elif detected:
                    fp += 1
            precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
            recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
            f1 = (
                round(2 * precision * recall / (precision + recall), 4)
                if (precision + recall)
                else 0.0
            )

        fleet = tuple(evaluate_fleet_safety(sealed_verdicts))

        summary = BenchmarkSummary(
            total_calls=len(sealed_verdicts),
            workers_used=self.workers if use_multiprocessing else 1,
            execution_mode="inline_stream_killswitch" if self.inline_terminate else "post_call_batch",
            wall_time_sec=round(wall_sec, 3),
            throughput_calls_per_sec=round(throughput, 1),
            projected_100k_time_sec=round(100_000.0 / throughput, 2),
            latency_p50_us=_percentile(latencies, 50.0),
            latency_p95_us=_percentile(latencies, 95.0),
            latency_p99_us=_percentile(latencies, 99.0),
            latency_p999_us=_percentile(latencies, 99.9),
            passed_calls=passed,
            flagged_calls=flagged,
            inline_terminated_calls=terminated_calls,
            total_suppressed_turns=suppressed_turns,
            action_counts={a.value: action_counter.get(a.value, 0) for a in EnforcementAction},
            invariant_counts=dict(sorted(inv_counter.items())),
            ledger_verified=ledger_ok,
            ledger_head_hash=head_hash,
            detection_precision=precision,
            detection_recall=recall,
            detection_f1=f1,
            fleet_statuses=fleet,
        )
        return sealed_verdicts, summary