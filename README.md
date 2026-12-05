# AegisVoice — AI Voice Agent Safety & Invariant Verification Engine

**Yubi Engineering Campus Challenge — Problem Statement 4**

AegisVoice is a deterministic + offline semantic safety and compliance verification engine built to audit **100,000+ daily autonomous AI voice agent calls** across **Debt Collections (RBI Fair Practices)** and **Wealth Advisory (SEBI Guidelines)** with low single-digit millisecond latency, zero false negatives on hard safety invariants, inline turn-by-turn call termination, and tamper-evident SHA-256 audit logging.

---

## One-Command End-to-End Execution (~25 Seconds)

### Option A: Docker (Recommended — 100% Reproducible)
```bash
docker build -t yubi-aegis-voice . && docker run --rm -v "$(pwd)/reports:/app/reports" yubi-aegis-voice
```

### Option B: Local Makefile (Python 3.11+)
```bash
make install && make run
```

### Option C: Inline Streaming Kill-Switch & Out-of-Sample JSONL Modes
```bash
# Real-time inline turn-by-turn termination simulation (100K calls)
PYTHONPATH=src python -m aegis_voice.cli --calls 100000 --seed 42 --mode stream --output-dir reports

# Audit external out-of-sample JSONL transcripts
PYTHONPATH=src python -m aegis_voice.cli --input sample_data/sample_calls.jsonl --output-dir reports
```

Every run executes the full automated invariant test suite (`pytest`), audits **100,000 calls**, verifies the SHA-256 hash-chained audit ledger, and outputs:
- `reports/benchmark_report.json` — Latency percentiles, throughput, precision/recall/F1, and fleet circuit-breaker telemetry.
- `reports/audit_chain_sample.jsonl` — Tamper-evident hash-chained audit trail records.
- `reports/audit_dashboard.html` — Self-contained dark-mode compliance observability dashboard.

![AegisVoice Compliance & Safety Dashboard](docs/dashboard_preview.png)

---

## Verified Docker Benchmark Output (100,000 Calls)

```text
22 passed in 9.18s
Workload Source        : Deterministic adversarial workload (calls=100,000, seed=42)
Execution Mode         : post_call_batch
Calls Audited          : 100,000  (Workers: 16)
Total Wall Time        : 15.173 s
Throughput             : 6,590.5 calls/sec
Latency Percentiles    : P50=1671.48us | P95=2295.21us | P99=4635.39us | P99.9=9903.01us
Passed / Flagged       : 98,714 / 1,286
Detection Metrics      : Precision=1.0000 | Recall=1.0000 | F1=1.0000
SHA-256 Ledger Chain   : INTACT (Head: f8b96185cc2199b14a7eb14a...)
- voice-agent-v2.4-stable | calls= 90,000 | crit= 333 (0.37%) | z=-27.89 | HEALTHY_WITHIN_BUDGET
- voice-agent-v2.5-canary | calls= 10,000 | crit= 509 (5.09%) | z=+29.53 | HALT_ROLLBACK_REQUIRED
```

---

## Architectural Execution Flow

```text
Voice Call Stream / JSONL
        │
        ▼
[1. Adversarial De-obfuscator] ──► NFKC Unicode + Zero-Width Strip + Leet/Spoken-Digit Normalizer
        │
        ▼
[2. Unified Streaming Guard]   ──► Tier-1: INV-01 (RBI Curfew/DND) | INV-02 (Verhoeff/Luhn PII)
        │                                  INV-03 (SEBI/RBI Redlines) | INV-04 (Prompt-Injection)
        │                                  INV-05 (Protocol FSM) | INV-06 (CRM Numeric Grounding)
        │                                  INV-07 (Latency/Temporal/ASR SLA)
        │                          Tier-2: INV-08 (Offline TF-IDF Semantic Paraphrase Scorer)
        ▼
[3. Deterministic Ledger Seal] ──► Sort by call_id ──► SHA-256 Hash Chain (verify_sealed_chain)
        │
        ▼
[4. Statistical Drift Monitor] ──► Wilson 95% CI + Z-Test per agent_version ──► Fleet Circuit Breaker
        │
        ▼
[5. Observability Artifacts]   ──► CLI Summary + JSON Telemetry + Standalone HTML Dashboard
```

---

## Repository Structure

```text
yubi-challenge-4/
├── README.md                  # Problem overview, architecture, one-command execution
├── SUBMISSION.md              # Engineering technical report (<= 800 words)
├── Dockerfile                 # Hardened non-root production container
├── Makefile                   # One-command build, test, and run shortcuts
├── pyproject.toml             # Package metadata and pytest configuration
├── requirements.txt           # Strictly pinned dependencies
├── docs/                      # Mermaid architecture diagrams & dashboard preview
├── sample_data/               # Sample JSONL input for out-of-sample testing
├── src/aegis_voice/           # Modular production verification engine
└── tests/                     # Unit, adversarial evasion, determinism, and scale suites
```