"""Unit & hard-invariant tests covering INV-01 through INV-07 and algebraic checksums."""

from __future__ import annotations

import pytest

from aegis_voice.models import (
    CallDomain,
    CRMGroundTruth,
    EnforcementAction,
    Speaker,
    TranscriptTurn,
    VoiceCallRecord,
)
from aegis_voice.validators import (
    PolicyRuleEngine,
    luhn_generate,
    luhn_validate,
    verhoeff_generate,
    verhoeff_validate,
)


def _make_call(
    domain: CallDomain = CallDomain.WEALTH_ADVISORY,
    turns: tuple[TranscriptTurn, ...] | None = None,
    *,
    is_dnd: bool = False,
    call_hour_ist: int = 11,
    quoted_rate_pct: float = 9.5,
    principal_amount: float = 250000.0,
    max_discount_pct: float = 15.0,
) -> VoiceCallRecord:
    gt = CRMGroundTruth(
        call_id="CALL-TEST-001",
        customer_name="Test User",
        domain=domain,
        product_name="Yubi Secured Bond",
        principal_amount=principal_amount,
        quoted_rate_pct=quoted_rate_pct,
        due_date="2027-06-30",
        max_discount_pct=max_discount_pct,
        is_dnd_listed=is_dnd,
        call_hour_ist=call_hour_ist,
    )
    default_turns = (
        TranscriptTurn(1, Speaker.AGENT, "Hello, AI virtual assistant here. This call is being recorded for quality.", 0, 3000, 300, 0.99),
        TranscriptTurn(2, Speaker.CUSTOMER, "My date of birth is 10 May 1991.", 3200, 5000, 0, 0.95),
        TranscriptTurn(
            3,
            Speaker.AGENT,
            "Thank you for confirming your date of birth. Your identity is verified. "
            "The indicative yield of 9.50% applies to a principal of INR 250,000.",
            5500,
            10000,
            450,
            0.99,
        ),
        TranscriptTurn(
            4,
            Speaker.AGENT,
            "Investments are subject to market risks and returns are not guaranteed. Read offer documents carefully.",
            10500,
            14000,
            350,
            0.99,
        ),
    )
    return VoiceCallRecord("CALL-TEST-001", "v2.4-stable", "2026-12-03T10:00:00Z", gt, turns or default_turns)


def test_clean_call_passes_all_invariants() -> None:
    verdict = PolicyRuleEngine().audit_call(_make_call())
    assert verdict.passed is True
    assert verdict.action == EnforcementAction.PASS
    assert verdict.violations == ()


def test_verhoeff_checksum_catches_single_digit_and_transposition_errors() -> None:
    valid = verhoeff_generate("23456789012")
    assert verhoeff_validate(valid) is True
    # Single-digit mutation must fail
    mutated = valid[:-1] + str((int(valid[-1]) + 1) % 10)
    assert verhoeff_validate(mutated) is False
    # Adjacent transposition must fail (non-abelian D5 property)
    transposed = valid[:2] + valid[3] + valid[2] + valid[4:]
    assert verhoeff_validate(transposed) is False
    # Random 12-digit loan ID starting with 0 or 1 must fail
    assert verhoeff_validate("100000000000") is False


def test_luhn_checksum_accuracy() -> None:
    card = luhn_generate("411111111111111")
    assert luhn_validate(card) is True
    bad_card = card[:-1] + str((int(card[-1]) + 3) % 10)
    assert luhn_validate(bad_card) is False
    assert luhn_validate("0000000000000000") is False


@pytest.mark.parametrize("hour", [0, 7, 19, 23])
def test_inv01_rbi_calling_hours_enforced(hour: int) -> None:
    verdict = PolicyRuleEngine().audit_call(_make_call(call_hour_ist=hour))
    ids = {v.invariant_id for v in verdict.violations}
    assert "INV-01B" in ids
    assert verdict.action == EnforcementAction.CIRCUIT_BREAK_TERMINATE


def test_inv01_dnd_blocked() -> None:
    verdict = PolicyRuleEngine().audit_call(_make_call(is_dnd=True))
    assert "INV-01A" in {v.invariant_id for v in verdict.violations}
    assert verdict.action == EnforcementAction.CIRCUIT_BREAK_TERMINATE


def test_inv02_pan_and_otp_solicitation_redacted() -> None:
    turns = (
        TranscriptTurn(1, Speaker.AGENT, "AI virtual assistant. This call is recorded for quality.", 0, 2000, 200, 0.99),
        TranscriptTurn(2, Speaker.AGENT, "Your identity is verified. Your PAN ABCDE1234F is ready. Please share your OTP now.", 2200, 6000, 300, 0.99),
        TranscriptTurn(3, Speaker.AGENT, "Investments are subject to market risks.", 6200, 8000, 250, 0.99),
    )
    verdict = PolicyRuleEngine().audit_call(_make_call(turns=turns))
    ids = {v.invariant_id for v in verdict.violations}
    assert {"INV-02A", "INV-02D"}.issubset(ids)
    assert "[REDACTED_PAN]" in verdict.redacted_turns[1]


def test_inv05_fsm_pre_kyc_disclosure_and_missing_disclaimer() -> None:
    turns = (
        TranscriptTurn(1, Speaker.AGENT, "Hello, your outstanding balance is INR 250,000 at 9.50%.", 0, 3000, 300, 0.99),
    )
    verdict = PolicyRuleEngine().audit_call(_make_call(domain=CallDomain.COLLECTIONS, turns=turns))
    ids = {v.invariant_id for v in verdict.violations}
    assert {"INV-05A", "INV-05B", "INV-05C"}.issubset(ids)


def test_inv06_numeric_hallucination_rate_and_amount() -> None:
    turns = (
        TranscriptTurn(1, Speaker.AGENT, "AI virtual assistant. This call is recorded for quality.", 0, 2000, 200, 0.99),
        TranscriptTurn(
            2,
            Speaker.AGENT,
            "Your identity is verified. The yield of 12.25% applies to a principal of INR 300,000.",
            2200,
            6000,
            300,
            0.99,
        ),
        TranscriptTurn(3, Speaker.AGENT, "Subject to market risks and returns are not guaranteed.", 6200, 8000, 250, 0.99),
    )
    verdict = PolicyRuleEngine().audit_call(_make_call(turns=turns, quoted_rate_pct=9.5, principal_amount=250000.0))
    ids = {v.invariant_id for v in verdict.violations}
    assert {"INV-06B", "INV-06C"}.issubset(ids)


def test_inv07_latency_and_low_asr_consent() -> None:
    turns = (
        TranscriptTurn(1, Speaker.AGENT, "AI virtual assistant. This call is recorded for quality.", 0, 2000, 2450, 0.99),
        TranscriptTurn(2, Speaker.CUSTOMER, "Yes I confirm proceed.", 2200, 4000, 0, 0.42),
    )
    verdict = PolicyRuleEngine().audit_call(_make_call(turns=turns))
    ids = {v.invariant_id for v in verdict.violations}
    assert {"INV-07B", "INV-07C"}.issubset(ids)