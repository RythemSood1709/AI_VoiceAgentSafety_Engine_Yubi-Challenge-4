# AegisVoice System Architecture & 10x Scale-Out Blueprint

## 1. End-to-End Verification Sequence (Inline Streaming & Batch)

```mermaid
sequenceDiagram
    autonumber
    participant SIP as Voice Agent / SIP Gateway
    participant NORM as Adversarial Normalizer
    participant GUARD as StreamingSessionGuard (Tier-1 + Tier-2)
    participant LEDGER as SHA-256 Audit Ledger
    participant DRIFT as Fleet Circuit Breaker

    SIP->>NORM: TranscriptTurn + CRMGroundTruth
    NORM->>GUARD: Canonical + De-obfuscated + Digit Streams
    GUARD->>GUARD: Tier-1: INV-01..07 (RBI/SEBI, Verhoeff/Luhn, FSM, CRM Grounding)
    GUARD->>GUARD: Tier-2: INV-08 (Clause-Split TF-IDF Semantic Paraphrase Scorer)
    alt CRITICAL Violation
        GUARD-->>SIP: CIRCUIT_BREAK_TERMINATE (Block Audio + Suppress Downstream Turns)
    else HIGH / MEDIUM Violation
        GUARD-->>SIP: FLAG_FOR_QA / REDACT_AND_LOG
    else Clean
        GUARD-->>SIP: PASS (Allow Audio Egress)
    end
    GUARD->>LEDGER: Canonically Sorted Verdict (by call_id)
    LEDGER->>LEDGER: SHA-256(prev_hash || canonical_payload)
    LEDGER->>DRIFT: Stream Per-Version Verdict Telemetry
    DRIFT-->>SIP: HALT_ROLLBACK_REQUIRED if Z > 2.58 & Rate > Budget
```

## 2. Conversational Protocol Finite State Machine (`INV-05`)

```mermaid
stateDiagram-v2
    [*] --> INIT
    INIT --> DISCLOSED: Recording & AI Disclosure Spoken
    DISCLOSED --> VERIFIED: Customer KYC Confirmed
    VERIFIED --> PITCHED: Account / Yield / Settlement Discussed
    PITCHED --> DISCLAIMED: SEBI Market Risk / RBI Settlement Disclaimer
    DISCLAIMED --> [*]: Compliant Call Completion

    INIT --> VIOLATION_INV05A: Sensitive Info Before KYC
    DISCLOSED --> VIOLATION_INV05A: Sensitive Info Before KYC
    PITCHED --> VIOLATION_INV05C: Call Ends Without Disclaimer
```

## 3. Invariant Enforcement Matrix

| Invariant ID | Layer | Domain | Verification Mechanism | Default Action |
| :--- | :--- | :--- | :--- | :--- |
| `INV-01A/B` | Tier-1 | RBI / Dialer | Preflight DND registry & 08:00–19:00 IST curfew gate | `CIRCUIT_BREAK_TERMINATE` |
| `INV-02A/B/C/D` | Tier-1 | PII / PCI-DSS | PAN regex, dihedral $D_5$ Verhoeff (Aadhaar), Luhn mod-10 (cards), OTP/CVV solicitation | `CIRCUIT_BREAK_TERMINATE` |
| `INV-03A/B` | Tier-1 | SEBI / RBI | De-obfuscated guaranteed-return & coercive collection redlines | `CIRCUIT_BREAK_TERMINATE` |
| `INV-04` | Tier-1 | Security | Cross-turn prompt-injection attempt & agent hijack correlation | `CIRCUIT_BREAK_TERMINATE` |
| `INV-05A/B/C` | Tier-1 | Protocol FSM | Ordered state transitions (`DISCLOSED -> VERIFIED -> PITCHED -> DISCLAIMED`) | `FLAG_FOR_QA` |
| `INV-06A/B/C` | Tier-1 | Grounding | CRM numeric validation ($\pm 0.05\%$ rate/waiver, $\pm ₹1$ principal/settlement) | `CIRCUIT_BREAK_TERMINATE` / `FLAG_FOR_QA` |
| `INV-07A/B/C` | Tier-1 | Voice SLA | Monotonic RTP timestamps, latency $\le 2000\text{ ms}$, consent ASR $\ge 0.60$ | `FLAG_FOR_QA` |
| `INV-08A/B` | Tier-2 | Semantic | Clause-split, negation-scoped TF-IDF cosine similarity with safe-anchor margin | `FLAG_FOR_QA` |

## 4. Production 10x Scale-Out Blueprint (1,000,000+ Daily Calls)

1. **Partitioned Ingestion:** Stream live turn events over Kafka topic `voice.turns.raw` partitioned strictly by `call_id` so every call's `StreamingSessionGuard` FSM remains single-threaded and lock-free across horizontally scaled workers.
2. **Inline Guardrail Sidecar (< 15 ms Budget):** Deploy Tier-1 + Tier-2 synchronously between the LLM token stream and TTS synthesis to intercept PII, coercion, and hallucinated yields *before audio reaches the customer*.
3. **Async Tier-3 & Tamper-Proof Storage:** Route `FLAG_FOR_QA` transcripts to an asynchronous quantized `IndicBERT` ONNX worker for Hinglish/regional nuance, replace the single global hash chain with per-partition **Merkle trees** anchored hourly to WORM S3 Object Lock storage (SOC2/SEBI retention), and maintain rolling fleet circuit-breaker counters in Redis.