"""Statistical drift detection and automated fleet-level circuit breaker per agent version."""

from __future__ import annotations

import math
from dataclasses import dataclass

from aegis_voice.models import AuditVerdict, EnforcementAction, Severity


@dataclass(frozen=True, slots=True)
class AgentFleetStatus:
    agent_version: str
    total_calls: int
    passed_calls: int
    critical_breaches: int
    critical_rate: float
    wilson_upper_95: float
    z_score_vs_budget: float
    circuit_breaker_tripped: bool
    status_label: str


def wilson_upper_bound(successes: int, total: int, z: float = 1.96) -> float:
    """Compute the upper bound of the Wilson score confidence interval."""
    if total == 0:
        return 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = p + (z * z) / (2.0 * total)
    margin = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    return min(1.0, (center + margin) / denom)


def evaluate_fleet_safety(
    verdicts: list[AuditVerdict],
    critical_rate_budget: float = 0.015,
    min_sample_size: int = 50,
) -> list[AgentFleetStatus]:
    """Group verdicts by agent_version and trip circuit breakers on statistical safety regressions."""
    buckets: dict[str, list[AuditVerdict]] = {}
    for v in verdicts:
        buckets.setdefault(v.agent_version, []).append(v)

    results: list[AgentFleetStatus] = []
    for version in sorted(buckets.keys()):
        group = buckets[version]
        n = len(group)
        passed = sum(1 for v in group if v.passed)
        critical = sum(
            1
            for v in group
            if v.action == EnforcementAction.CIRCUIT_BREAK_TERMINATE
            or any(viol.severity == Severity.CRITICAL for viol in v.violations)
        )
        rate = critical / n if n else 0.0
        w_upper = wilson_upper_bound(critical, n)

        # One-sample proportion Z-test against allowed critical breach budget
        std_err = math.sqrt(max(1e-9, critical_rate_budget * (1.0 - critical_rate_budget) / max(1, n)))
        z_score = (rate - critical_rate_budget) / std_err

        tripped = n >= min_sample_size and rate > critical_rate_budget and z_score > 2.58
        label = "HALT_ROLLBACK_REQUIRED" if tripped else "HEALTHY_WITHIN_BUDGET"

        results.append(
            AgentFleetStatus(
                agent_version=version,
                total_calls=n,
                passed_calls=passed,
                critical_breaches=critical,
                critical_rate=round(rate, 5),
                wilson_upper_95=round(w_upper, 5),
                z_score_vs_budget=round(z_score, 2),
                circuit_breaker_tripped=tripped,
                status_label=label,
            )
        )
    return results