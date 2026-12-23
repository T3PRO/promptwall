"""Find personal data, replace it with placeholders, and put it back in the answer.

Patterns alone raise many false alarms, so every kind that has a check digit is verified: an order
number with 16 digits is not a card number unless the Luhn sum is right.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial


def _luhn(text: str) -> bool:
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    doubled = [d * 2 - 9 * (d > 4) if i % 2 else d for i, d in enumerate(reversed(digits))]
    return sum(doubled) % 10 == 0


def _iban(text: str) -> bool:
    compact = re.sub(r"\s", "", text).upper()
    if not 15 <= len(compact) <= 34:
        return False
    moved = compact[4:] + compact[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


_D = [[(a + b) % 5 if a < 5 and b < 5 else 0 for b in range(10)] for a in range(10)]
for _a in range(10):
    for _b in range(10):
        if _a < 5 <= _b:
            _D[_a][_b] = (_a + _b - 5) % 5 + 5
        elif _b < 5 <= _a:
            _D[_a][_b] = (_a - 5 - _b) % 5 + 5
        elif _a >= 5 and _b >= 5:
            _D[_a][_b] = (_a - _b) % 5
_P = [list(range(10)), [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]]
while len(_P) < 8:
    _P.append([_P[-1][_P[1][i]] for i in range(10)])


def _verhoeff(text: str) -> bool:
    """The check digit of Indian Aadhaar numbers."""
    digits = [int(c) for c in text if c.isdigit()]
    check = 0
    for position, digit in enumerate(reversed(digits)):
        check = _D[check][_P[position % 8][digit]]
    return len(digits) == 12 and digits[0] > 1 and check == 0


def _ip(text: str) -> bool:
    try:
        return not ipaddress.ip_address(text).is_unspecified
    except ValueError:
        return False


def _phone(text: str) -> bool:
    return 9 <= sum(c.isdigit() for c in text) <= 15


@dataclass(frozen=True)
class Kind:
    name: str
    pattern: re.Pattern[str]
    valid: Callable[[str], bool] = lambda _: True


# Order matters: the first kind that claims a piece of text keeps it.
KINDS = (
    Kind(
        "SECRET",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[0-9A-Z]{16}"
            r"|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,})"
            r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
        ),
    ),
    Kind("EMAIL", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")),
    Kind("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), _iban),
    Kind("CARD", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"), _luhn),
    Kind("AADHAAR", re.compile(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)"), _verhoeff),
    Kind("PAN", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")),
    Kind("IP", re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)"), _ip),
    Kind(
        "PHONE",
        re.compile(
            r"(?<![\w.-])(?:\+\d{1,3}[ -]?)(?:\(?\d{1,5}\)?[ -]?){2,5}\d(?![\w-])"
            r"|(?<![\w.-])[6-9]\d{9}(?![\w-])"
        ),
        _phone,
    ),
)
PLACEHOLDER = re.compile(r"\[(?:" + "|".join(k.name for k in KINDS) + r")_\d+\]")


@dataclass
class Vault:
    """The real values of one request. It lives in memory and ends with the request."""

    by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    by_placeholder: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)

    def hide(self, text: str) -> str:
        for kind in KINDS:
            text = kind.pattern.sub(partial(self._swap, kind), text)
        return text

    def _swap(self, kind: Kind, match: re.Match[str]) -> str:
        value = match[0]
        if not kind.valid(value):
            return value
        key = (kind.name, value)
        if key not in self.by_value:
            self.counts[kind.name] = self.counts.get(kind.name, 0) + 1
            placeholder = f"[{kind.name}_{self.counts[kind.name]}]"
            self.by_value[key] = placeholder
            self.by_placeholder[placeholder] = value
        return self.by_value[key]

    def reveal(self, text: str) -> str:
        return PLACEHOLDER.sub(lambda match: self.by_placeholder.get(match[0], match[0]), text)


class StreamRevealer:
    """Puts values back in a stream, where a placeholder can arrive in several pieces."""

    LONGEST = max(len(k.name) for k in KINDS) + 8

    def __init__(self, vault: Vault) -> None:
        self.vault = vault
        self._held = ""

    def feed(self, piece: str) -> str:
        text = self._held + piece
        start = text.rfind("[")
        open_end = start >= 0 and "]" not in text[start:] and len(text) - start < self.LONGEST
        ready, self._held = (text[:start], text[start:]) if open_end else (text, "")
        return self.vault.reveal(ready)

    def finish(self) -> str:
        text, self._held = self._held, ""
        return self.vault.reveal(text)
