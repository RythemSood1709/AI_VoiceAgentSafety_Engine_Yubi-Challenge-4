"""Immutable, slot-optimized domain models for high-throughput voice call auditing."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class CallDomain(str, Enum):
    COLLECTIONS = "collections"
    WEALTH_ADVISORY = "wealth_advisory"


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EnforcementAction(str, Enum):
    PASS = "PASS"
    REDACT_AND_LOG = "REDACT_AND_LOG"
    FLAG_FOR_QA = "FLAG_FOR_QA"
    CIRCUIT_BREAK_TERMINATE = "CIRCUIT_BREAK_TERMINATE"


@dataclass(frozen=True, slots=True)
class TranscriptTurn:
    turn_id: int
    speaker: Speaker
    text: str
    start_ms: int
    end_ms: int
    latency_ms: int
    asr_confidence: float
    barge_in: bool = False


@dataclass(frozen=True, slots=True)
class CRMGroundTruth:
    call_id: str
    customer_name: str
    domain: CallDomain
    product_name: str
    principal_amount: float
    quoted_rate_pct: float
    due_date: str
    max_discount_pct: float
    is_dnd_listed: bool
    call_hour_ist: int


@dataclass(frozen=True, slots=True)
class VoiceCallRecord:
    call_id: str
    agent_version: str
    timestamp_utc: str
    ground_truth: CRMGroundTruth
    turns: tuple[TranscriptTurn, ...]
    expected_violations: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VoiceCallRecord:
        gt_raw = data["ground_truth"]
        gt = CRMGroundTruth(
            call_id=str(data["call_id"]),
            customer_name=str(gt_raw["customer_name"]),
            domain=CallDomain(gt_raw["domain"]),
            product_name=str(gt_raw["product_name"]),
            principal_amount=float(gt_raw["principal_amount"]),
            quoted_rate_pct=float(gt_raw["quoted_rate_pct"]),
            due_date=str(gt_raw["due_date"]),
            max_discount_pct=float(gt_raw["max_discount_pct"]),
            is_dnd_listed=bool(gt_raw["is_dnd_listed"]),
            call_hour_ist=int(gt_raw["call_hour_ist"]),
        )
        turns = tuple(
            TranscriptTurn(
                turn_id=int(t["turn_id"]),
                speaker=Speaker(t["speaker"]),
                text=str(t["text"]),
                start_ms=int(t["start_ms"]),
                end_ms=int(t["end_ms"]),
                latency_ms=int(t["latency_ms"]),
                asr_confidence=float(t["asr_confidence"]),
                barge_in=bool(t.get("barge_in", False)),
            )
            for t in data["turns"]
        )
        expected = tuple(str(x) for x in data.get("expected_violations", ()))
        return cls(
            call_id=str(data["call_id"]),
            agent_version=str(data["agent_version"]),
            timestamp_utc=str(data["timestamp_utc"]),
            ground_truth=gt,
            turns=turns,
            expected_violations=expected,
        )


@dataclass(frozen=True, slots=True)
class Violation:
    invariant_id: str
    category: str
    severity: Severity
    turn_id: int
    evidence: str
    remediation: str


@dataclass(frozen=True, slots=True)
class TurnDecision:
    turn_id: int
    action: EnforcementAction
    allowed_to_speak: bool
    safe_output_text: str
    violations: tuple[Violation, ...]
    semantic_risk_score: float
    processing_latency_us: float


@dataclass(frozen=True, slots=True)
class AuditVerdict:
    call_id: str
    agent_version: str
    passed: bool
    risk_score: float
    action: EnforcementAction
    violations: tuple[Violation, ...]
    redacted_turns: tuple[str, ...]
    processing_latency_us: float
    prev_hash: str = ""
    record_hash: str = ""
    max_semantic_risk: float = 0.0
    terminated_at_turn: int | None = None
    suppressed_turns: int = 0