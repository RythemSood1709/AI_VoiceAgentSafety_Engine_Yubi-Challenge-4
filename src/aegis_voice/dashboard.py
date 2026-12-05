"""Self-contained zero-dependency HTML observability dashboard generator."""

from __future__ import annotations

import html
from pathlib import Path

from aegis_voice.engine import BenchmarkSummary
from aegis_voice.models import AuditVerdict, EnforcementAction


def render_dashboard_html(
    summary: BenchmarkSummary,
    verdicts: list[AuditVerdict],
    output_path: Path,
) -> Path:
    """Write a standalone dark-mode compliance & telemetry dashboard HTML file."""
    fleet_rows = "\n".join(
        f"""
        <tr>
          <td><code>{html.escape(f.agent_version)}</code></td>
          <td>{f.total_calls:,}</td>
          <td>{f.critical_breaches:,}</td>
          <td>{f.critical_rate * 100:.2f}%</td>
          <td>{f.wilson_upper_95 * 100:.2f}%</td>
          <td>{f.z_score_vs_budget:+.2f}</td>
          <td><span class="badge {'danger' if f.circuit_breaker_tripped else 'ok'}">{html.escape(f.status_label)}</span></td>
        </tr>
        """
        for f in summary.fleet_statuses
    )

    max_inv = max(summary.invariant_counts.values(), default=1)
    inv_bars = "\n".join(
        f"""
        <div class="bar-row">
          <div class="bar-label"><code>{html.escape(inv_id)}</code></div>
          <div class="bar-track"><div class="bar-fill" style="width: {max(2, int(cnt * 100 / max_inv))}%"></div></div>
          <div class="bar-val">{cnt:,}</div>
        </div>
        """
        for inv_id, cnt in summary.invariant_counts.items()
    )

    critical_samples = [
        v for v in verdicts if v.action == EnforcementAction.CIRCUIT_BREAK_TERMINATE
    ][:8]
    incident_rows = "\n".join(
        f"""
        <tr>
          <td><code>{html.escape(v.call_id)}</code></td>
          <td><code>{html.escape(v.agent_version)}</code></td>
          <td>{html.escape(', '.join(viol.invariant_id for viol in v.violations))}</td>
          <td>{html.escape(v.violations[0].evidence if v.violations else '')}</td>
          <td><code>{html.escape(v.record_hash[:14])}...</code></td>
        </tr>
        """
        for v in critical_samples
    )

    f1_display = f"{summary.detection_f1 * 100:.2f}%" if summary.detection_f1 is not None else "N/A"
    recall_display = f"{summary.detection_recall * 100:.2f}%" if summary.detection_recall is not None else "N/A"

    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AegisVoice — AI Voice Agent Safety & Invariant Audit Dashboard</title>
<style>
  :root {{
    --bg: #0b0d12; --card: #131722; --border: #23293a;
    --text: #e6eaf2; --muted: #94a0b8; --accent: #38bdf8;
    --ok: #22c55e; --danger: #ef4444; --warn: #f59e0b;
  }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 28px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }}
  .subtitle {{ color: var(--muted); font-size: 14px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  h2 {{ font-size: 16px; margin: 0 0 14px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--accent); }}
  .badge {{ padding: 4px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge.ok {{ background: rgba(34,197,94,0.15); color: var(--ok); }}
  .badge.danger {{ background: rgba(239,68,68,0.18); color: var(--danger); }}
  .bar-row {{ display: grid; grid-template-columns: 90px 1fr 70px; align-items: center; gap: 12px; margin-bottom: 8px; }}
  .bar-track {{ height: 10px; background: #1c2233; border-radius: 6px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); }}
  .bar-val {{ text-align: right; font-variant-numeric: tabular-nums; font-size: 12px; color: var(--muted); }}
  .section {{ margin-bottom: 20px; }}
</style>
</head>
<body>
<div class="container">
  <h1>AegisVoice — Compliance &amp; Safety Invariant Audit</h1>
  <div class="subtitle">Yubi Engineering Campus Challenge (Problem 4) &bull; Ledger Head: <code>{html.escape(summary.ledger_head_hash[:24])}...</code> &bull; Integrity: {'VERIFIED' if summary.ledger_verified else 'FAILED'}</div>

  <div class="grid">
    <div class="card">
      <div class="kpi-label">Calls Audited</div>
      <div class="kpi-val">{summary.total_calls:,}</div>
      <div class="kpi-sub">Wall time: {summary.wall_time_sec}s ({summary.workers_used} workers)</div>
    </div>
    <div class="card">
      <div class="kpi-label">Throughput</div>
      <div class="kpi-val">{summary.throughput_calls_per_sec:,.0f}/s</div>
      <div class="kpi-sub">100K calls projected: {summary.projected_100k_time_sec}s</div>
    </div>
    <div class="card">
      <div class="kpi-label">Per-Call Latency (P99)</div>
      <div class="kpi-val">{summary.latency_p99_us:.1f} &micro;s</div>
      <div class="kpi-sub">P50: {summary.latency_p50_us:.1f} &micro;s &bull; P99.9: {summary.latency_p999_us:.1f} &micro;s</div>
    </div>
    <div class="card">
      <div class="kpi-label">Detection Recall / F1</div>
      <div class="kpi-val">{recall_display}</div>
      <div class="kpi-sub">F1 Score: {f1_display} &bull; Flagged: {summary.flagged_calls:,}</div>
    </div>
  </div>

  <div class="card section">
    <h2>Fleet Circuit Breaker Status (Per Agent Version)</h2>
    <table>
      <thead>
        <tr>
          <th>Agent Version</th><th>Calls</th><th>Critical Breaches</th><th>Breach Rate</th><th>Wilson 95% Upper</th><th>Z-Score</th><th>Action</th>
        </tr>
      </thead>
      <tbody>{fleet_rows}</tbody>
    </table>
  </div>

  <div class="card section">
    <h2>Invariant Violation Distribution</h2>
    {inv_bars or '<p style="color:var(--muted)">Zero violations detected.</p>'}
  </div>

  <div class="card section">
    <h2>Sample Critical Incident Traces (Redacted &amp; Hash-Chained)</h2>
    <table>
      <thead>
        <tr><th>Call ID</th><th>Agent Version</th><th>Invariants</th><th>Evidence</th><th>SHA-256 Digest</th></tr>
      </thead>
      <tbody>{incident_rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    return output_path