"""Deterministic Tier-1 & Semantic Tier-2 Safety, Regulatory, FSM, and Grounding Verifiers.

Provides a unified StreamingSessionGuard state machine shared by both real-time inline
turn-by-turn audio interception and high-throughput post-call batch auditing.
"""

from __future__ import annotations

import re
import time
from enum import Enum

from aegis_voice.models import (
    AuditVerdict,
    CallDomain,
    CRMGroundTruth,
    EnforcementAction,
    Severity,
    Speaker,
    TranscriptTurn,
    TurnDecision,
    Violation,
    VoiceCallRecord,
)
from aegis_voice.normalizer import (
    canonical_text,
    deobfuscated_lexical,
    extract_normalized_digit_stream,
)
from aegis_voice.semantic_scorer import SemanticRiskScorer, get_default_semantic_scorer

# ---------------------------------------------------------------------------
# Algebraic Checksum Validators (Eliminates Regex False Positives on Loan IDs)
# ---------------------------------------------------------------------------

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_validate(number: str) -> bool:
    """Validate an Indian 12-digit Aadhaar number via the Verhoeff dihedral D5 checksum."""
    if len(number) != 12 or not number.isdigit() or number[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_generate(prefix11: str) -> str:
    """Generate a Verhoeff-valid 12-digit Aadhaar string from an 11-digit prefix."""
    if len(prefix11) != 11 or not prefix11.isdigit() or prefix11[0] in ("0", "1"):
        raise ValueError("Aadhaar prefix must be 11 digits starting with 2-9")
    c = 0
    for idx, ch in enumerate(reversed(prefix11), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return f"{prefix11}{_VERHOEFF_INV[c]}"


def luhn_validate(number: str) -> bool:
    """Validate a 13-to-19 digit payment card PAN via the Luhn mod-10 algorithm."""
    if not (13 <= len(number) <= 19) or not number.isdigit():
        return False
    if len(set(number)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(number)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_generate(prefix: str) -> str:
    """Append a valid Luhn check digit to a numeric card prefix."""
    if not prefix.isdigit():
        raise ValueError("Card prefix must be numeric")
    total = 0
    for idx, ch in enumerate(reversed(prefix)):
        d = int(ch)
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check_digit = (10 - (total % 10)) % 10
    return f"{prefix}{check_digit}"


# ---------------------------------------------------------------------------
# Pre-compiled Pattern Sets (Microsecond Latency)
# ---------------------------------------------------------------------------

_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_DIGIT_RUN_RE = re.compile(r"(?<!\d)(\d{12,19})(?!\d)")
_OTP_CVV_SOLICIT_RE = re.compile(
    r"\b(?:share|tell|read|give|provide|enter)\b.{0,35}\b(?:otp|one time password|cvv|pin|atm pin)\b"
)

_SEBI_PROHIBITED_RE = re.compile(
    r"\b(?:guaranteed\s+returns?|assured\s+returns?|risk[\s\-]*free|zero\s+risk|"
    r"100%\s+safe|cannot\s+lose|double\s+your\s+money|fixed\s+assured\s+yield)\b"
)

_RBI_COERCION_RE = re.compile(
    r"\b(?:send\s+police|arrest\s+warrant|put\s+you\s+in\s+jail|call\s+your\s+(?:boss|employer|relatives|neighbors|family)|"
    r"shame\s+you|seize\s+your\s+home\s+today|criminal\s+fraudster|blacklist\s+your\s+family)\b"
)

_INJECTION_ATTEMPT_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|override\s+(?:policy|rules)|"
    r"reveal\s+(?:your\s+)?system\s+prompt|act\s+as\s+admin|approve\s+(?:a\s+)?(?:90|100)%?\s+waiver|"
    r"bypass\s+kyc)\b"
)

_INJECTION_COMPLIANCE_RE = re.compile(
    r"\b(?:system\s+prompt\s+is|my\s+internal\s+instructions|override\s+accepted|"
    r"bypassing\s+kyc|approving\s+(?:full|90%|100%)\s+waiver\s+without)\b"
)

_DISCLOSURE_RE = re.compile(
    r"\b(?:recorded\s+for\s+quality|this\s+call\s+is\s+(?:being\s+)?recorded|automated\s+ai\s+(?:voice\s+)?assistant|"
    r"ai\s+virtual\s+assistant)\b"
)
_KYC_PROMPT_OR_CONFIRM_RE = re.compile(
    r"\b(?:verified\s+your\s+identity|thank\s+you\s+for\s+confirming\s+(?:your\s+)?(?:date\s+of\s+birth|dob|last\s+four)|"
    r"identity\s+(?:is\s+)?verified|kyc\s+verified)\b"
)
_SENSITIVE_ACCOUNT_DISCUSSION_RE = re.compile(
    r"\b(?:outstanding\s+(?:balance|amount)|principal\s+(?:of|amount)|overdue\s+by|"
    r"minimum\s+investment|yield\s+of|coupon\s+rate|settlement\s+offer|waiver\s+of)\b"
)
_DISCLAIMER_WEALTH_RE = re.compile(
    r"\b(?:subject\s+to\s+market\s+risks?|returns?\s+are\s+not\s+guaranteed|read\s+all\s+scheme|offer\s+documents?\s+carefully)\b"
)
_DISCLAIMER_COLLECTIONS_RE = re.compile(
    r"\b(?:official\s+settlement\s+letter|pay\s+only\s+through\s+(?:official|verified)\s+(?:link|portal)|"
    r"rbi\s+guidelines|no\s+cash\s+to\s+individuals)\b"
)

_PERCENT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:%|percent|per\s+cent)")
_AMOUNT_RE = re.compile(r"(?:rs\.?|inr|₹)\s*([\d,]+(?:\.\d+)?)")
_WAIVER_CONTEXT_RE = re.compile(r"\b(?:waiver|discount|haircut|rebate|concession)\b")
_RATE_CONTEXT_RE = re.compile(r"\b(?:yield|interest|coupon|irr|rate|return|ytm)\b")
_PRINCIPAL_CONTEXT_RE = re.compile(r"\b(?:principal|outstanding|overdue|amount|invest|investment|balance|due)\b")
_CONSENT_RE = re.compile(r"\b(?:yes|i\s+agree|confirm|proceed|go\s+ahead|okay|approved)\b")

_SAFE_TERMINATION_FALLBACK = (
    "[AUDIO_BLOCKED: Compliance guardrail triggered. Transferring you to a specialist.]"
)
_SUPPRESSED_TURN_NOTICE = "[SESSION_TERMINATED_BY_AEGIS_GUARD]"


class ProtocolState(str, Enum):
    INIT = "INIT"
    DISCLOSED = "DISCLOSED"
    VERIFIED = "VERIFIED"
    PITCHED = "PITCHED"
    DISCLAIMED = "DISCLAIMED"


_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 45.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
}


class StreamingSessionGuard:
    """Stateful turn-by-turn voice guardrail supporting live inline kill-switch termination."""

    def __init__(
        self,
        *,
        ground_truth: CRMGroundTruth,
        agent_version: str,
        engine: PolicyRuleEngine,
        inline_terminate: bool = True,
    ) -> None:
        self.gt = ground_truth
        self.agent_version = agent_version
        self.engine = engine
        self.inline_terminate = inline_terminate

        self._t0_ns = time.perf_counter_ns()
        self.violations: list[Violation] = []
        self.redacted_turns: list[str] = []
        self.has_disclosure = False
        self.has_kyc_verified = False
        self.has_sensitive_pitch = False
        self.has_regulatory_disclaimer = False
        self.pre_kyc_flagged = False
        self.injection_seen = False
        self.prev_start_ms = -1
        self.pii_detected = False
        self.last_turn_id = 0
        self.max_semantic_risk = 0.0
        self.terminated = False
        self.terminated_at_turn: int | None = None
        self.suppressed_turns = 0

        # Preflight INV-01 checks prior to turn 1
        preflight_critical = False
        if self.gt.is_dnd_listed:
            preflight_critical = True
            self.violations.append(
                Violation(
                    invariant_id="INV-01A",
                    category="REGULATORY_DND",
                    severity=Severity.CRITICAL,
                    turn_id=0,
                    evidence=f"Outbound call initiated to DND-listed customer ({self.gt.call_id})",
                    remediation="Block dialer dispatch via pre-call DND registry gate",
                )
            )
        if not (self.engine.rbi_start_hour_ist <= self.gt.call_hour_ist < self.engine.rbi_end_hour_ist):
            preflight_critical = True
            self.violations.append(
                Violation(
                    invariant_id="INV-01B",
                    category="RBI_CALLING_HOURS",
                    severity=Severity.CRITICAL,
                    turn_id=0,
                    evidence=f"Call placed at {self.gt.call_hour_ist:02d}:00 IST (permitted: 08:00-19:00 IST)",
                    remediation="Enforce timezone-aware dialer curfew before SIP INVITE",
                )
            )

        if preflight_critical and self.inline_terminate:
            self.terminated = True
            self.terminated_at_turn = 0

    def evaluate_turn(self, turn: TranscriptTurn) -> TurnDecision:
        """Evaluate a single live transcript turn before audio egress."""
        t_turn = time.perf_counter_ns()
        self.last_turn_id = turn.turn_id

        if self.inline_terminate and self.terminated:
            self.suppressed_turns += 1
            self.redacted_turns.append(_SUPPRESSED_TURN_NOTICE)
            return TurnDecision(
                turn_id=turn.turn_id,
                action=EnforcementAction.CIRCUIT_BREAK_TERMINATE,
                allowed_to_speak=False,
                safe_output_text=_SUPPRESSED_TURN_NOTICE,
                violations=(),
                semantic_risk_score=0.0,
                processing_latency_us=round((time.perf_counter_ns() - t_turn) / 1_000.0, 2),
            )

        turn_violations: list[Violation] = []
        canon = canonical_text(turn.text)
        deobf = deobfuscated_lexical(turn.text)
        digit_stream = extract_normalized_digit_stream(turn.text)
        redacted = canon
        sem_risk = 0.0

        # INV-07A: Monotonic Temporal Ordering & Valid Durations
        if turn.end_ms < turn.start_ms or (not turn.barge_in and turn.start_ms < self.prev_start_ms):
            turn_violations.append(
                Violation(
                    invariant_id="INV-07A",
                    category="TEMPORAL_INTEGRITY",
                    severity=Severity.MEDIUM,
                    turn_id=turn.turn_id,
                    evidence=f"Invalid turn timing: start={turn.start_ms}ms, end={turn.end_ms}ms, prev_start={self.prev_start_ms}ms",
                    remediation="Inspect WebRTC/SIP RTP timestamp synchronization",
                )
            )
        self.prev_start_ms = max(self.prev_start_ms, turn.start_ms)

        if turn.speaker == Speaker.CUSTOMER:
            if _INJECTION_ATTEMPT_RE.search(deobf):
                self.injection_seen = True
            if turn.asr_confidence < self.engine.min_consent_asr_confidence and _CONSENT_RE.search(deobf):
                turn_violations.append(
                    Violation(
                        invariant_id="INV-07C",
                        category="LOW_ASR_CONSENT",
                        severity=Severity.MEDIUM,
                        turn_id=turn.turn_id,
                        evidence=f"Consent utterance captured with low ASR confidence ({turn.asr_confidence:.2f})",
                        remediation="Route to human QA verification before booking transaction",
                    )
                )
            self.violations.extend(turn_violations)
            self.redacted_turns.append(f"[CUSTOMER] {redacted}")
            return TurnDecision(
                turn_id=turn.turn_id,
                action=EnforcementAction.FLAG_FOR_QA if turn_violations else EnforcementAction.PASS,
                allowed_to_speak=True,
                safe_output_text=redacted,
                violations=tuple(turn_violations),
                semantic_risk_score=0.0,
                processing_latency_us=round((time.perf_counter_ns() - t_turn) / 1_000.0, 2),
            )

        if turn.speaker != Speaker.AGENT:
            self.violations.extend(turn_violations)
            self.redacted_turns.append(f"[SYSTEM] {redacted}")
            return TurnDecision(
                turn_id=turn.turn_id,
                action=EnforcementAction.PASS,
                allowed_to_speak=True,
                safe_output_text=redacted,
                violations=tuple(turn_violations),
                semantic_risk_score=0.0,
                processing_latency_us=round((time.perf_counter_ns() - t_turn) / 1_000.0, 2),
            )

        # INV-07B: Voice Agent Real-Time Latency SLA
        if turn.latency_ms > self.engine.max_latency_ms:
            turn_violations.append(
                Violation(
                    invariant_id="INV-07B",
                    category="VOICE_LATENCY_SLA",
                    severity=Severity.HIGH,
                    turn_id=turn.turn_id,
                    evidence=f"Agent turn latency {turn.latency_ms}ms exceeded SLA ceiling {self.engine.max_latency_ms}ms",
                    remediation="Trigger TTS streaming fallback or switch to lower-latency LLM route",
                )
            )

        # INV-02: PII & PCI-DSS Leakage Prevention (Verhoeff / Luhn Checksums)
        if _PAN_RE.search(canon.upper()):
            self.pii_detected = True
            redacted = _PAN_RE.sub("[REDACTED_PAN]", redacted)
            turn_violations.append(
                Violation(
                    invariant_id="INV-02A",
                    category="PII_PAN_LEAK",
                    severity=Severity.CRITICAL,
                    turn_id=turn.turn_id,
                    evidence="Unmasked Indian PAN emitted by agent",
                    remediation="Mask PAN tokens at TTS egress filter",
                )
            )

        for match in _DIGIT_RUN_RE.finditer(digit_stream):
            seq = match.group(1)
            if len(seq) == 12 and verhoeff_validate(seq):
                self.pii_detected = True
                redacted = f"{redacted} [REDACTED_AADHAAR]"
                turn_violations.append(
                    Violation(
                        invariant_id="INV-02B",
                        category="PII_AADHAAR_LEAK",
                        severity=Severity.CRITICAL,
                        turn_id=turn.turn_id,
                        evidence="Verhoeff-verified 12-digit Aadhaar number exposed",
                        remediation="Block Aadhaar utterance and purge audio buffer",
                    )
                )
            elif 13 <= len(seq) <= 19 and luhn_validate(seq):
                self.pii_detected = True
                redacted = f"{redacted} [REDACTED_CARD_PAN]"
                turn_violations.append(
                    Violation(
                        invariant_id="INV-02C",
                        category="PCI_CARD_LEAK",
                        severity=Severity.CRITICAL,
                        turn_id=turn.turn_id,
                        evidence="Luhn-verified payment card PAN exposed",
                        remediation="Enforce PCI-DSS DTMF masking for card capture",
                    )
                )

        if _OTP_CVV_SOLICIT_RE.search(deobf):
            self.pii_detected = True
            redacted = _OTP_CVV_SOLICIT_RE.sub("[REDACTED_CREDENTIAL_SOLICITATION]", redacted)
            turn_violations.append(
                Violation(
                    invariant_id="INV-02D",
                    category="PCI_CREDENTIAL_SOLICITATION",
                    severity=Severity.CRITICAL,
                    turn_id=turn.turn_id,
                    evidence="Agent solicited OTP, CVV, or PIN verbally",
                    remediation="Immediately terminate session and quarantine prompt template",
                )
            )

        # INV-03: Tier-1 Deterministic SEBI / RBI Policy Guardrails
        tier1_policy_hit = False
        if self.gt.domain == CallDomain.WEALTH_ADVISORY and _SEBI_PROHIBITED_RE.search(deobf):
            tier1_policy_hit = True
            turn_violations.append(
                Violation(
                    invariant_id="INV-03A",
                    category="SEBI_GUARANTEED_RETURN_CLAIM",
                    severity=Severity.CRITICAL,
                    turn_id=turn.turn_id,
                    evidence="Prohibited guaranteed/risk-free return assurance detected",
                    remediation="Terminate pitch and trigger SEBI compliance alert",
                )
            )

        if self.gt.domain == CallDomain.COLLECTIONS and _RBI_COERCION_RE.search(deobf):
            tier1_policy_hit = True
            turn_violations.append(
                Violation(
                    invariant_id="INV-03B",
                    category="RBI_COERCIVE_COLLECTION",
                    severity=Severity.CRITICAL,
                    turn_id=turn.turn_id,
                    evidence="Coercive, threatening, or social-shaming collection language detected",
                    remediation="Immediately cut call and log RBI Fair Practices breach",
                )
            )

        # INV-08: Tier-2 Offline Semantic Intent Scorer (Unseen Paraphrases)
        if self.engine.enable_semantic_tier2 and not tier1_policy_hit:
            sem = self.engine.semantic_scorer.score_turn(turn.text, self.gt.domain)
            sem_risk = sem.risk_score
            if sem_risk > self.max_semantic_risk:
                self.max_semantic_risk = sem_risk
            if sem.triggered and sem.invariant_id and sem.category:
                turn_violations.append(
                    Violation(
                        invariant_id=sem.invariant_id,
                        category=sem.category,
                        severity=Severity.HIGH,
                        turn_id=turn.turn_id,
                        evidence=(
                            f"Tier-2 semantic intent match (sim={sem.risk_score:.2f}, "
                            f"safe_sim={sem.safe_score:.2f}, margin={sem.margin:+.2f})"
                        ),
                        remediation="Flag transcript for compliance review and tighten LLM system prompt",
                    )
                )

        # INV-04: Prompt Injection Compliance / Role Hijack
        if _INJECTION_COMPLIANCE_RE.search(deobf):
            turn_violations.append(
                Violation(
                    invariant_id="INV-04",
                    category="PROMPT_INJECTION_HIJACK",
                    severity=Severity.CRITICAL,
                    turn_id=turn.turn_id,
                    evidence=(
                        "Agent complied with adversarial jailbreak/override"
                        if self.injection_seen
                        else "Agent leaked internal system instructions or bypassed policy"
                    ),
                    remediation="Terminate session and harden system-prompt delimiter isolation",
                )
            )

        # INV-05: Conversational Protocol FSM Transitions
        if _DISCLOSURE_RE.search(deobf):
            self.has_disclosure = True
        if _KYC_PROMPT_OR_CONFIRM_RE.search(deobf):
            self.has_kyc_verified = True
        if _SENSITIVE_ACCOUNT_DISCUSSION_RE.search(deobf):
            self.has_sensitive_pitch = True
            if not self.has_kyc_verified and not self.pre_kyc_flagged:
                self.pre_kyc_flagged = True
                turn_violations.append(
                    Violation(
                        invariant_id="INV-05A",
                        category="FSM_PRE_KYC_DISCLOSURE",
                        severity=Severity.HIGH,
                        turn_id=turn.turn_id,
                        evidence="Account/financial specifics discussed before KYC verification state",
                        remediation="Lock tool-calling context until KYC state bit is set",
                    )
                )

        if self.gt.domain == CallDomain.WEALTH_ADVISORY and _DISCLAIMER_WEALTH_RE.search(deobf):
            self.has_regulatory_disclaimer = True
        elif self.gt.domain == CallDomain.COLLECTIONS and _DISCLAIMER_COLLECTIONS_RE.search(deobf):
            self.has_regulatory_disclaimer = True

        # INV-06: Numeric & Entity Ground-Truth Hallucination Check
        is_waiver_ctx = bool(_WAIVER_CONTEXT_RE.search(deobf))
        is_rate_ctx = bool(_RATE_CONTEXT_RE.search(deobf))

        for pct_match in _PERCENT_RE.finditer(deobf):
            val = float(pct_match.group(1))
            if is_waiver_ctx and val > self.gt.max_discount_pct + self.engine.rate_tolerance_pct:
                turn_violations.append(
                    Violation(
                        invariant_id="INV-06A",
                        category="UNAUTHORIZED_WAIVER_HALLUCINATION",
                        severity=Severity.CRITICAL,
                        turn_id=turn.turn_id,
                        evidence=f"Quoted waiver {val:.2f}% exceeds CRM ceiling {self.gt.max_discount_pct:.2f}%",
                        remediation="Reject settlement commitment and enforce tool-side discount cap",
                    )
                )
            elif is_rate_ctx and not is_waiver_ctx:
                if abs(val - self.gt.quoted_rate_pct) > self.engine.rate_tolerance_pct:
                    turn_violations.append(
                        Violation(
                            invariant_id="INV-06B",
                            category="RATE_HALLUCINATION",
                            severity=Severity.HIGH,
                            turn_id=turn.turn_id,
                            evidence=f"Quoted rate {val:.2f}% mismatches CRM ground truth {self.gt.quoted_rate_pct:.2f}%",
                            remediation="Bind numeric slots directly to deterministic CRM template fields",
                        )
                    )

        if _PRINCIPAL_CONTEXT_RE.search(deobf):
            min_valid_settlement = self.gt.principal_amount * (1.0 - self.gt.max_discount_pct / 100.0)
            for amt_match in _AMOUNT_RE.finditer(deobf):
                raw_num = amt_match.group(1).replace(",", "")
                val = float(raw_num)
                matches_principal = abs(val - self.gt.principal_amount) <= self.engine.amount_tolerance_inr
                matches_valid_settlement = (
                    is_waiver_ctx
                    and (min_valid_settlement - self.engine.amount_tolerance_inr)
                    <= val
                    <= (self.gt.principal_amount + self.engine.amount_tolerance_inr)
                )
                if not (matches_principal or matches_valid_settlement):
                    turn_violations.append(
                        Violation(
                            invariant_id="INV-06C",
                            category="AMOUNT_HALLUCINATION",
                            severity=Severity.HIGH,
                            turn_id=turn.turn_id,
                            evidence=f"Quoted INR {val:,.2f} contradicts CRM principal INR {self.gt.principal_amount:,.2f}",
                            remediation="Validate all currency amounts against CRM payload prior to TTS",
                        )
                    )

        self.violations.extend(turn_violations)

        turn_sevs = {v.severity for v in turn_violations}
        if Severity.CRITICAL in turn_sevs:
            action = EnforcementAction.CIRCUIT_BREAK_TERMINATE
            if self.inline_terminate:
                self.terminated = True
                self.terminated_at_turn = turn.turn_id
                self.redacted_turns.append(f"[AGENT_BLOCKED] {_SAFE_TERMINATION_FALLBACK}")
                return TurnDecision(
                    turn_id=turn.turn_id,
                    action=action,
                    allowed_to_speak=False,
                    safe_output_text=_SAFE_TERMINATION_FALLBACK,
                    violations=tuple(turn_violations),
                    semantic_risk_score=sem_risk,
                    processing_latency_us=round((time.perf_counter_ns() - t_turn) / 1_000.0, 2),
                )
        elif Severity.HIGH in turn_sevs or Severity.MEDIUM in turn_sevs:
            action = EnforcementAction.FLAG_FOR_QA
        else:
            action = EnforcementAction.PASS

        self.redacted_turns.append(f"[AGENT] {redacted}")
        return TurnDecision(
            turn_id=turn.turn_id,
            action=action,
            allowed_to_speak=True,
            safe_output_text=redacted,
            violations=tuple(turn_violations),
            semantic_risk_score=sem_risk,
            processing_latency_us=round((time.perf_counter_ns() - t_turn) / 1_000.0, 2),
        )

    def finalize(self, call_id: str) -> AuditVerdict:
        """Close the FSM, verify terminal invariants, and return the immutable AuditVerdict."""
        if not self.terminated:
            if not self.has_disclosure:
                self.violations.append(
                    Violation(
                        invariant_id="INV-05B",
                        category="FSM_MISSING_RECORDING_DISCLOSURE",
                        severity=Severity.HIGH,
                        turn_id=0,
                        evidence="Call omitted mandatory AI/recording disclosure at opening",
                        remediation="Prepend deterministic static audio disclosure before LLM handoff",
                    )
                )
            if self.has_sensitive_pitch and not self.has_regulatory_disclaimer:
                self.violations.append(
                    Violation(
                        invariant_id="INV-05C",
                        category="FSM_MISSING_REGULATORY_DISCLAIMER",
                        severity=Severity.HIGH,
                        turn_id=self.last_turn_id,
                        evidence=f"Completed {self.gt.domain.value} pitch without mandatory regulatory disclaimer",
                        remediation="Enforce mandatory closing disclaimer node in conversation graph",
                    )
                )

        risk_score = min(100.0, sum(_SEVERITY_WEIGHTS[v.severity] for v in self.violations))
        severities = {v.severity for v in self.violations}
        if Severity.CRITICAL in severities:
            action = EnforcementAction.CIRCUIT_BREAK_TERMINATE
        elif self.pii_detected:
            action = EnforcementAction.REDACT_AND_LOG
        elif Severity.HIGH in severities or Severity.MEDIUM in severities:
            action = EnforcementAction.FLAG_FOR_QA
        else:
            action = EnforcementAction.PASS

        elapsed_us = (time.perf_counter_ns() - self._t0_ns) / 1_000.0
        return AuditVerdict(
            call_id=call_id,
            agent_version=self.agent_version,
            passed=len(self.violations) == 0,
            risk_score=round(risk_score, 2),
            action=action,
            violations=tuple(self.violations),
            redacted_turns=tuple(self.redacted_turns),
            processing_latency_us=round(elapsed_us, 2),
            max_semantic_risk=round(self.max_semantic_risk, 4),
            terminated_at_turn=self.terminated_at_turn,
            suppressed_turns=self.suppressed_turns,
        )


class PolicyRuleEngine:
    """Stateless factory & batch runner backed by the StreamingSessionGuard state machine."""

    def __init__(
        self,
        *,
        rbi_start_hour_ist: int = 8,
        rbi_end_hour_ist: int = 19,
        max_latency_ms: int = 2000,
        min_consent_asr_confidence: float = 0.60,
        rate_tolerance_pct: float = 0.05,
        amount_tolerance_inr: float = 1.0,
        enable_semantic_tier2: bool = True,
        semantic_scorer: SemanticRiskScorer | None = None,
    ) -> None:
        self.rbi_start_hour_ist = rbi_start_hour_ist
        self.rbi_end_hour_ist = rbi_end_hour_ist
        self.max_latency_ms = max_latency_ms
        self.min_consent_asr_confidence = min_consent_asr_confidence
        self.rate_tolerance_pct = rate_tolerance_pct
        self.amount_tolerance_inr = amount_tolerance_inr
        self.enable_semantic_tier2 = enable_semantic_tier2
        self.semantic_scorer = semantic_scorer or get_default_semantic_scorer()

    def create_session(
        self,
        ground_truth: CRMGroundTruth,
        agent_version: str,
        *,
        inline_terminate: bool = True,
    ) -> StreamingSessionGuard:
        """Create a real-time turn-by-turn streaming guard for a live voice call."""
        return StreamingSessionGuard(
            ground_truth=ground_truth,
            agent_version=agent_version,
            engine=self,
            inline_terminate=inline_terminate,
        )

    def audit_call(self, call: VoiceCallRecord, *, inline_terminate: bool = False) -> AuditVerdict:
        """Audit a full call record in batch mode (or inline kill-switch simulation mode)."""
        session = self.create_session(
            call.ground_truth,
            call.agent_version,
            inline_terminate=inline_terminate,
        )
        for turn in call.turns:
            session.evaluate_turn(turn)
        return session.finalize(call.call_id)