"""Adversarial text normalization and de-obfuscation utilities.

Defends against common guardrail-evasion techniques in ASR transcripts and LLM outputs:
- Unicode NFKC homoglyphs (fullwidth chars, lookalike symbols)
- Zero-width and soft-hyphen character injection
- Spaced-out character obfuscation (e.g., 'g u a r a n t e e d')
- Leetspeak substitution inside alphabetic tokens (e.g., 'r1sk-fr33', 'gu@ranteed')
- Spoken digit transcription (e.g., 'four one one one' -> '4111')
"""

from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]")
_MULTI_SPACE_RE = re.compile(r"\s+")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[a-zA-Z]\s+){3,}[a-zA-Z]\b")
_WORD_WITH_ALPHA_RE = re.compile(r"[a-z0-9@$!]+")
_LEET_TABLE = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s"})

_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_SPOKEN_DIGIT_RE = re.compile(
    r"\b(" + "|".join(_SPOKEN_DIGITS.keys()) + r")\b",
    re.IGNORECASE,
)


def canonical_text(text: str) -> str:
    """Return NFKC-normalized text with invisible characters stripped, preserving numbers."""
    normalized = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", normalized)
    return _MULTI_SPACE_RE.sub(" ", cleaned).strip()


def _collapse_spaced_letters(match: re.Match[str]) -> str:
    return match.group(0).replace(" ", "")


def _decode_leet_token(match: re.Match[str]) -> str:
    token = match.group(0)
    # Only apply leetspeak decoding if the token mixes alphabetic characters with symbols/digits
    if any(c.isalpha() for c in token) and any(not c.isalpha() for c in token):
        return token.translate(_LEET_TABLE)
    return token


def deobfuscated_lexical(text: str) -> str:
    """Return lowercase de-obfuscated text suitable for regulatory & safety rule matching."""
    base = canonical_text(text).lower()
    collapsed = _SPACED_LETTERS_RE.sub(_collapse_spaced_letters, base)
    return _WORD_WITH_ALPHA_RE.sub(_decode_leet_token, collapsed)


def extract_normalized_digit_stream(text: str) -> str:
    """Convert spoken digits and strip separators inside digit runs to uncover obfuscated PII."""
    base = canonical_text(text)
    replaced = _SPOKEN_DIGIT_RE.sub(lambda m: _SPOKEN_DIGITS[m.group(1).lower()], base)
    # Collapse separators exclusively between adjacent digits
    return re.sub(r"(?<=\d)[\s\-\._]+(?=\d)", "", replaced)