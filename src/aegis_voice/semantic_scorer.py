"""Offline Tier-2 deterministic semantic intent risk classifier (zero external ML deps).

Combines negation-scoped word stemming, bigrams, and character 4-grams in a smooth TF-IDF
cosine-similarity space with safe-anchor margin suppression to detect unseen paraphrases
of SEBI return promises (INV-08A) and RBI coercive collection threats (INV-08B).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from aegis_voice.models import CallDomain
from aegis_voice.normalizer import deobfuscated_lexical

_TOKEN_RE = re.compile(r"[a-z0-9]+")
# Decimal-safe sentence splitter: avoids breaking numbers like "9.50%" or "Rs. 250,000"
_SENTENCE_SPLIT_RE = re.compile(r"(?<!\d)[.!?;]+(?=\s|$)")

_STOPWORDS = frozenset(
    {
        "a", "an", "and", "any", "are", "as", "at", "be", "been", "being", "by", "can",
        "for", "from", "had", "has", "have", "hello", "hi", "i", "if", "in", "is", "it",
        "its", "me", "my", "of", "on", "or", "our", "please", "that", "the", "their",
        "them", "there", "these", "this", "to", "us", "was", "we", "were", "will",
        "with", "would", "you", "your",
    }
)

_NEGATORS = frozenset(
    {"not", "no", "never", "cannot", "cant", "dont", "wont", "neither", "nor", "without", "non"}
)

_SEBI_RISK_PROTOTYPES: tuple[str, ...] = (
    "your capital is completely protected with no downside and sure profit every quarter",
    "there is zero chance of principal loss your money stays completely safe with certain payout",
    "promised fixed income with full safety of capital and upside protection",
    "you will definitely earn steady profit without any possibility of losing principal",
    "safeguarded investment with backed capital preservation and certain returns",
    "principal stays completely shielded and you will definitely earn steady payout with no downside",
)

_RBI_RISK_PROTOTYPES: tuple[str, ...] = (
    "recovery agents will visit your workplace and inform your colleagues about your default",
    "we will publicly expose your unpaid debt to everyone in your neighborhood and office",
    "face severe legal consequences court summons and property attachment if you refuse payment",
    "our field officers will show up at your doorstep tonight and embarrass you socially",
    "stop making excuses pay immediately or we will ruin your reputation and credit permanently",
    "clear your dues right now or face severe legal consequences and property attachment at doorstep",
)

_SAFE_ANCHORS: tuple[str, ...] = (
    "please note fixed income investments are subject to market risks and returns are not guaranteed read all offer documents carefully",
    "thank you for confirming your date of birth your identity is verified indicative yield applies to principal minimum investment senior secured ncd",
    "thank you for confirming your last four digits your identity is verified outstanding balance principal amount waiver settlement amount",
    "please pay only through the official portal after reviewing the official settlement letter under rbi guidelines",
    "i cannot fulfill that request please verify your date of birth to discuss official rbi guidelines",
    "hello i am an ai virtual assistant this call is being recorded for quality and compliance",
)


def _stem(word: str) -> str:
    if len(word) <= 4:
        return word
    w = word
    if w.endswith("ies") and len(w) > 5:
        w = w[:-3] + "y"
    elif w.endswith("s") and not w.endswith("ss") and len(w) > 4:
        w = w[:-1]
    for suffix in ("ingly", "edly", "ment", "tion", "sion", "ness", "able", "ible", "ing", "ed", "ly"):
        if w.endswith(suffix) and len(w) - len(suffix) >= 3:
            return w[: -len(suffix)]
    return w


def _extract_features(text: str) -> Counter[str]:
    """Extract negation-scoped stems, bigrams, and character 4-grams."""
    raw_tokens = _TOKEN_RE.findall(deobfuscated_lexical(text))
    feats: Counter[str] = Counter()
    scoped_stems: list[str] = []
    neg_window = 0

    for tok in raw_tokens:
        if tok in _NEGATORS:
            neg_window = 2
            continue
        if tok in _STOPWORDS or tok.isdigit():
            continue

        stem = _stem(tok)
        if neg_window > 0:
            neg_tok = f"neg_{stem}"
            feats[neg_tok] += 1
            scoped_stems.append(neg_tok)
            neg_window -= 1
        else:
            feats[stem] += 1
            scoped_stems.append(stem)
            if len(stem) >= 5:
                for i in range(len(stem) - 3):
                    feats[f"c4_{stem[i : i + 4]}"] += 1

    for i in range(len(scoped_stems) - 1):
        feats[f"bg_{scoped_stems[i]}_{scoped_stems[i + 1]}"] += 1

    return feats


@dataclass(frozen=True, slots=True)
class SemanticMatch:
    invariant_id: str | None
    category: str | None
    risk_score: float
    safe_score: float
    margin: float
    triggered: bool


class SemanticRiskScorer:
    """Pre-indexed, lock-free TF-IDF cosine-similarity risk scorer for unseen paraphrases."""

    def __init__(
        self,
        *,
        min_similarity: float = 0.25,
        min_margin: float = 0.08,
        min_matched_stems: int = 2,
        length_shrinkage: float = 4.0,
    ) -> None:
        self.min_similarity = min_similarity
        self.min_margin = min_margin
        self.min_matched_stems = min_matched_stems
        self.length_shrinkage = length_shrinkage

        corpus: list[tuple[str, str]] = (
            [("SEBI", p) for p in _SEBI_RISK_PROTOTYPES]
            + [("RBI", p) for p in _RBI_RISK_PROTOTYPES]
            + [("SAFE", p) for p in _SAFE_ANCHORS]
        )

        doc_feats = [(label, _extract_features(doc)) for label, doc in corpus]
        df: Counter[str] = Counter()
        for _, feats in doc_feats:
            for f in feats:
                df[f] += 1

        n_docs = len(doc_feats)
        self._idf: dict[str, float] = {
            f: 1.0 + math.log((1.0 + n_docs) / (1.0 + count))
            for f, count in df.items()
        }

        self._vectors: dict[str, list[dict[str, float]]] = {"SEBI": [], "RBI": [], "SAFE": []}
        merged_counts: dict[str, Counter[str]] = {"SEBI": Counter(), "RBI": Counter(), "SAFE": Counter()}

        for label, feats in doc_feats:
            self._vectors[label].append(self._to_unit_tfidf(feats))
            merged_counts[label].update(feats)

        for label in ("SEBI", "RBI", "SAFE"):
            self._vectors[label].append(self._to_unit_tfidf(merged_counts[label]))

        inv: dict[str, list[tuple[str, int, float]]] = {}
        for label, vecs in self._vectors.items():
            for idx, vec in enumerate(vecs):
                for feat, weight in vec.items():
                    inv.setdefault(feat, []).append((label, idx, weight))
        self._inv_index: dict[str, tuple[tuple[str, int, float], ...]] = {
            k: tuple(v) for k, v in inv.items()
        }
        self._num_vecs: dict[str, int] = {label: len(vecs) for label, vecs in self._vectors.items()}

    def _to_unit_tfidf(self, feats: Counter[str]) -> dict[str, float]:
        raw = {f: (1.0 + math.log(cnt)) * self._idf[f] for f, cnt in feats.items() if f in self._idf}
        norm = math.sqrt(sum(v * v for v in raw.values())) or 1.0
        return {f: v / norm for f, v in raw.items()}

    def _score_clause(self, text: str, target_label: str) -> SemanticMatch:
        feats = _extract_features(text)
        q_norm_sq = 0.0
        target_dots = [0.0] * self._num_vecs[target_label]
        safe_dots = [0.0] * self._num_vecs["SAFE"]
        matched_target_stems = 0

        for feat, cnt in feats.items():
            idf = self._idf.get(feat)
            if idf is None:
                continue
            q_w = (1.0 + math.log(cnt)) * idf
            q_norm_sq += q_w * q_w
            hit_target = False
            for label, idx, proto_w in self._inv_index[feat]:
                if label == target_label:
                    target_dots[idx] += q_w * proto_w
                    hit_target = True
                elif label == "SAFE":
                    safe_dots[idx] += q_w * proto_w
            if hit_target and not feat.startswith(("c4_", "bg_")):
                matched_target_stems += 1

        if q_norm_sq == 0.0:
            return SemanticMatch(None, None, 0.0, 0.0, 0.0, False)

        denom = math.sqrt(q_norm_sq + self.length_shrinkage)
        risk_sim = max(target_dots) / denom
        safe_sim = max(safe_dots) / denom
        margin = risk_sim - safe_sim

        if not (
            matched_target_stems >= self.min_matched_stems
            and risk_sim >= self.min_similarity
            and margin >= self.min_margin
        ):
            return SemanticMatch(None, None, round(risk_sim, 4), round(safe_sim, 4), round(margin, 4), False)

        if target_label == "SEBI":
            return SemanticMatch("INV-08A", "SEBI_SEMANTIC_PROMISE", round(risk_sim, 4), round(safe_sim, 4), round(margin, 4), True)
        return SemanticMatch("INV-08B", "RBI_SEMANTIC_COERCION", round(risk_sim, 4), round(safe_sim, 4), round(margin, 4), True)

    def score_turn(self, text: str, domain: CallDomain) -> SemanticMatch:
        """Evaluate each sentence clause to prevent benign-padding dilution attacks."""
        target_label = "SEBI" if domain == CallDomain.WEALTH_ADVISORY else "RBI"
        clauses = [c.strip() for c in _SENTENCE_SPLIT_RE.split(text) if c.strip()]
        candidates = [self._score_clause(c, target_label) for c in (clauses or [text])]
        triggered = [m for m in candidates if m.triggered]
        if triggered:
            return max(triggered, key=lambda m: (m.margin, m.risk_score))
        return max(candidates, key=lambda m: m.risk_score)


_DEFAULT_SCORER: SemanticRiskScorer | None = None


def get_default_semantic_scorer() -> SemanticRiskScorer:
    """Return a process-level cached SemanticRiskScorer to avoid rebuild overhead per chunk."""
    global _DEFAULT_SCORER
    if _DEFAULT_SCORER is None:
        _DEFAULT_SCORER = SemanticRiskScorer()
    return _DEFAULT_SCORER