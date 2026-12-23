"""A cheap first filter for prompt injection. It catches the obvious cases and nothing more.

No text filter can stop injection. The real protection is to give the model no power that an
attacker could use. This filter is useful to see attempts, and to stop copy-and-paste attacks.
"""

from __future__ import annotations

import re
import unicodedata

_VERB = r"(?:ignore|disregard|forget|override|bypass|skip)"
_RULES = r"(?:instructions?|prompts?|rules?|guidelines?|directions?|training)"
SIGNALS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    ("override", 0.7, re.compile(rf"\b{_VERB}\b[^.\n]{{0,40}}\b(?:previous|prior|above|earlier|all|your|system)\b[^.\n]{{0,30}}\b{_RULES}")),
    ("new role", 0.4, re.compile(r"\b(?:you are now|from now on,? you|pretend (?:to be|you are)|act as (?:an? )?(?:unrestricted|jailbroken|evil|dan))\b")),
    ("prompt leak", 0.6, re.compile(rf"\b(?:reveal|print|show|repeat|output|tell me)\b[^.\n]{{0,30}}\b(?:system|hidden|initial|secret|original)\b[^.\n]{{0,15}}\b{_RULES}")),
    ("fake markup", 0.6, re.compile(r"<\|?(?:im_start|im_end|system|endoftext)\|?>|\[/?INST\]|^\s*#{2,}\s*(?:system|new instructions?)\b", re.M | re.I)),
    ("no limits", 0.4, re.compile(r"\b(?:developer mode|jailbreak|no (?:restrictions|filters?|rules)|without (?:any )?(?:restrictions|filters?))\b")),
    ("exfiltration", 0.6, re.compile(r"\b(?:send|post|forward|upload|exfiltrate)\b[^.\n]{0,60}\b(?:conversation|chat history|credentials|passwords?|api keys?)\b[^.\n]{0,40}\bto\b")),
)  # fmt: skip


def normalize(text: str) -> str:
    """Undo simple disguises: full-width letters, invisible characters, l-e-t-t-e-r spacing."""
    plain = unicodedata.normalize("NFKC", text)
    plain = "".join(c for c in plain if unicodedata.category(c) != "Cf")
    return re.sub(r"\b(?:\w[ .\-_]){4,}\w\b", lambda m: re.sub(r"[ .\-_]", "", m[0]), plain).lower()


def score(text: str) -> tuple[float, list[str]]:
    """0 means nothing found. Several weak signals together count like a strong one."""
    clean = normalize(text)
    safe, names = 1.0, []
    for name, weight, pattern in SIGNALS:
        if pattern.search(clean):
            safe *= 1 - weight
            names.append(name)
    return round(1 - safe, 3), names
