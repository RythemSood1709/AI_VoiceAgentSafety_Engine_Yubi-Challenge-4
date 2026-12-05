"""Command-line interface for running benchmarks or auditing external JSONL call logs."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from aegis_voice.dashboard import render_dashboard_html
from aegis_voice.engine import VerificationEngine
from aegis_voice.models import VoiceCallRecord
from aegis_voice.simulator import generate_workload


def _load_jsonl(path: Path) -> list[VoiceCallRecord]:
    records: list[VoiceCallRecord] = []
    with path.open("r", encoding="utf-8") as fh:
        for raw in fh:
            stripped = raw.strip()
            if not stripped:
                continue
            records.append(VoiceCallRecord.from_dict(json.loads(stripped)))
    if not records:
        raise ValueError(f"No call records found in {path}")
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AegisVoice: High-Throughput AI Voice Agent Safety & Invariant Verifier"
    )
    parser.add_argument("--calls", type=int, default=100_000, help="Number of synthetic calls to audit")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--workers", type=int, default=None, help="Worker processes (default: CPU count)")
    parser.add_argument(
        "--mode",
        choices=("batch", "stream"),
        default="batch",
        help="Execution mode: post-call batch audit or inline turn-by-turn streaming kill-switch",
    )
    parser.add_argument("--input", type=Path, default=None, help="Optional JSONL file for out-of-sample auditing")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Directory for audit artifacts")
    args = parser.parse_args(argv)

    if args.input is not None:
        calls = _load_jsonl(args.input)
        source_desc = f"JSONL dataset ({args.input})"
    else:
        calls = generate_workload(num_calls=args.calls, seed=args.seed)
        source_desc = f"Deterministic adversarial workload (calls={args.calls:,}, seed={args.seed})"

    engine = VerificationEngine(workers=args.workers, inline_terminate=(args.mode == "stream"))
    verdicts, summary = engine.run_batch(calls)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    report_path = args.output_dir / "benchmark_report.json"
    report_path.write_text(json.dumps(asdict(summary), indent=2), encoding="utf-8")

    chain_path = args.output_dir / "audit_chain_sample.jsonl"
    with chain_path.open("w", encoding="utf-8") as fh:
        for v in verdicts[:250]:
            fh.write(
                json.dumps(
                    {
                        "call_id": v.call_id,
                        "agent_version": v.agent_version,
                        "passed": v.passed,
                        "risk_score": v.risk_score,
                        "max_semantic_risk": v.max_semantic_risk,
                        "terminated_at_turn": v.terminated_at_turn,
                        "action": v.action.value,
                        "violations": [viol.invariant_id for viol in v.violations],
                        "prev_hash": v.prev_hash,
                        "record_hash": v.record_hash,
                    }
                )
                + "\n"
            )

    dashboard_path = render_dashboard_html(summary, verdicts, args.output_dir / "audit_dashboard.html")

    print("=" * 74)
    print("AEGISVOICE :: AI VOICE AGENT SAFETY & INVARIANT VERIFICATION REPORT")
    print("=" * 74)
    print(f"Workload Source        : {source_desc}")
    print(f"Execution Mode         : {summary.execution_mode}")
    print(f"Calls Audited          : {summary.total_calls:,}  (Workers: {summary.workers_used})")
    print(f"Total Wall Time        : {summary.wall_time_sec:.3f} s")
    print(f"Throughput             : {summary.throughput_calls_per_sec:,.1f} calls/sec")
    print(f"Projected 100K Time    : {summary.projected_100k_time_sec:.2f} s")
    print(
        f"Latency Percentiles    : P50={summary.latency_p50_us}us | "
        f"P95={summary.latency_p95_us}us | P99={summary.latency_p99_us}us | P99.9={summary.latency_p999_us}us"
    )
    print(f"Passed / Flagged       : {summary.passed_calls:,} / {summary.flagged_calls:,}")
    if summary.execution_mode == "inline_stream_killswitch":
        print(
            f"Inline Kill-Switch     : {summary.inline_terminated_calls:,} calls halted mid-stream "
            f"({summary.total_suppressed_turns:,} downstream turns suppressed)"
        )
    if summary.detection_f1 is not None:
        print(
            f"Detection Metrics      : Precision={summary.detection_precision:.4f} | "
            f"Recall={summary.detection_recall:.4f} | F1={summary.detection_f1:.4f}"
        )
    print(
        f"SHA-256 Ledger Chain   : {'INTACT' if summary.ledger_verified else 'CORRUPTED'} "
        f"(Head: {summary.ledger_head_hash[:24]}...)"
    )
    print("-" * 74)
    print("Fleet Circuit Breaker Status:")
    for fs in summary.fleet_statuses:
        print(
            f"  - {fs.agent_version:<25} | calls={fs.total_calls:>7,} | "
            f"crit={fs.critical_breaches:>4,} ({fs.critical_rate * 100:5.2f}%) | "
            f"z={fs.z_score_vs_budget:+6.2f} | {fs.status_label}"
        )
    print("-" * 74)
    print(f"Artifacts Written      : {report_path}, {chain_path}, {dashboard_path}")
    print("=" * 74)

    return 0 if summary.ledger_verified else 1


if __name__ == "__main__":
    raise SystemExit(main())