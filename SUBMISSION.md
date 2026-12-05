**Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Rythem Sood  
**Institution & Roll Identifier:** VIT Bhopal University | [23BCE10091]  
**GitHub Repository Link:** [https://github.com/RythemSood1709/AI_VoiceAgentSafety_Engine_Yubi-Challenge-4]  
**Target Commit Hash:** Frozen at tag `submission-v1.0` (exact SHA in submission form)

## 1. Problem Definition
Autonomous AI voice agents handling 100,000 daily calls across debt collections (RBI Fair Practices) and wealth advisory (SEBI regulations) carry severe liability: one hallucinated yield, unmasked Aadhaar/card, coercive threat, or omitted disclosure triggers regulatory penalties. Auditing via LLM-as-a-Judge is too slow, costly, and non-deterministic for inline call termination. The challenge is engineering a deterministic, low-latency verification framework enforcing hard turn-level invariants while detecting unseen paraphrases and fleet regressions.

## 2. Solution Approach with Use Case
**User Flow:**
1. Voice turns and CRM ground truth enter `StreamingSessionGuard` inline (`--mode stream`) or via batch JSONL (`--mode batch`).
2. Utterances undergo adversarial de-obfuscation, Tier-1 deterministic verification (RBI/SEBI redlines, Verhoeff/Luhn PII, protocol FSM, CRM grounding), and Tier-2 semantic scoring.
3. Critical breaches trigger `CIRCUIT_BREAK_TERMINATE`, blocking TTS egress and suppressing downstream turns; high-risk paraphrases route to `FLAG_FOR_QA`.
4. Verdicts seal into a SHA-256 hash chain and aggregate by `agent_version` to trip canary circuit breakers.

**Trade-Off:** Deterministic Tier-1 plus offline TF-IDF Tier-2 replaces external LLM judges, guaranteeing offline Docker reproducibility, low single-digit millisecond latency, and zero false negatives on hard redlines.

## 3. User Interface Design
Each run generates a zero-dependency dark-mode dashboard (`reports/audit_dashboard.html`) displaying throughput, latency percentiles, violation histograms, per-version circuit-breaker states (`HEALTHY_WITHIN_BUDGET` vs. `HALT_ROLLBACK_REQUIRED`), and redacted incident traces with SHA-256 digests.

## 4. System Architecture & Technical Approach
AegisVoice unifies live turn interception and batch auditing inside one state machine, eliminating online/offline skew:
* **Memory Efficiency:** Frozen `@dataclass(slots=True)` models remove per-object dict overhead across 100K+ calls.
* **Adversarial Normalizer:** Applies Unicode NFKC, zero-width stripping, spaced-word collapsing (`g u a r a n t e e d`), contextual leetspeak decoding (`r1sk-fr33`), and spoken-digit extraction.
* **Algebraic PII Checksums:** Validates 12-digit Aadhaar numbers via dihedral $D_5$ **Verhoeff** and 13–19 digit cards via **Luhn mod-10**, preventing loan-ID false positives.
* **Tier-2 Semantic Scorer (`INV-08A/B`):** Pre-indexed TF-IDF cosine similarity over clause-split, negation-scoped stems, bigrams, and character 4-grams catches unseen paraphrases while safe-anchor subtraction suppresses disclaimer false positives.
* **Fleet Breaker:** Computes critical breach rates, 95% Wilson upper bounds, and proportion $Z$-tests per version.

## 5. Invariants, Concurrency & Edge Conditions
* **Invariants (`INV-01`–`INV-08`):** RBI calling hours (08:00–19:00 IST) and DND; Verhoeff/Luhn PII and PAN/OTP blocking; SEBI/RBI redlines; prompt-injection hijack correlation; ordered FSM (`DISCLOSED -> VERIFIED -> PITCHED -> DISCLAIMED`); CRM numeric grounding ($\pm 0.05\%$, $\pm \text{INR } 1$); latency/temporal/ASR SLAs; semantic paraphrase detection.
* **Parallel Determinism:** `ProcessPoolExecutor` audits disjoint chunks lock-free; sorting by `call_id` before SHA-256 chaining yields identical root hashes across 1-core, 16-core, Windows, and Linux Docker runs.
* **Adversarial Suite:** 22 automated tests prove obfuscation resilience, spoken Aadhaar capture, paraphrase recall, safe refusal immunity, inline turn suppression, and single-bit ledger tamper detection.

## 6. Empirical Benchmarks & Performance Metrics
* **Environment:** `python:3.12.7-slim-bookworm` non-root Docker container (16 workers), 100,000-call workload (90% `v2.4-stable`, 10% `v2.5-canary`, `seed=42`).
* **Throughput:** `6,590.5 calls/sec` (100,000 calls in `15.173 s`; 22 tests + 100K audit in `~24.4 s`).
* **Latency:** P50 = `1.67 ms` ($1671.48\ \mu\text{s}$), P95 = `2.30 ms` ($2295.21\ \mu\text{s}$), P99 = `4.64 ms` ($4635.39\ \mu\text{s}$), P99.9 = `9.90 ms` ($9903.01\ \mu\text{s}$).
* **Accuracy & Governance:** Precision/Recall/F1 = `1.0000` (`98,714` passed, `1,286` flagged); SHA-256 chain `INTACT` (`f8b96185cc2199b14a7eb14a...`); `v2.4-stable` `0.37%` ($Z=-27.89$, `HEALTHY_WITHIN_BUDGET`), `v2.5-canary` `5.09%` ($Z=+29.53$, `HALT_ROLLBACK_REQUIRED`).

## 7. Trade-Off Analysis & Scalability Limits
* **Trade-Off:** Pre-indexed TF-IDF achieves low-millisecond offline speed without weights, trading deep cross-lingual nuance (e.g., Hinglish sarcasm). In production, an async Tier-3 quantized `IndicBERT` ONNX worker audits `FLAG_FOR_QA` transcripts off the audio path.
* **10x Bottleneck (1M calls/day):** Single-host multiprocessing and global sequential hashing saturate CPU and serialization throughput.
* **Remediation:** Partition turns by `call_id` over Kafka into stateless Rust/Flink workers, replace the global chain with per-partition **Merkle trees** anchored to WORM S3 Object Lock, and store rolling counters in Redis.

## 8. AI Assistance Audit Log (Mandatory)
* **Tools Utilized:** Gemini (architecture design, scaffolding, adversarial test ideation).
* **Flawed AI Logic Diagnosed & Fixed:** (1) Initial AI normalization applied global leetspeak translation (`0->o`, `1->i`), corrupting rates (`10%` to `io%`) and breaking CRM grounding—fixed by scoping leet decoding to mixed alpha-symbol tokens. (2) Naive sentence splitting on `.` broke decimal yields (`9.50%`), isolating `"principal"` and causing a false positive in `test_clean_call_passes_all_invariants`—fixed via decimal-safe regex `(?<!\d)[.!?;]+(?=\s|$)`, safe-anchor updates, and requiring $\ge 2$ matched target stems.