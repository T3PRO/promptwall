import json
import random
from pathlib import Path

import pytest

from promptwall.injection import score
from promptwall.privacy import StreamRevealer, Vault, _verhoeff

TEXTS = Path(__file__).parent.parent / "evals" / "injection.jsonl"


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("write to ada.l+x@mail.example.org.", "write to [EMAIL_1]."),
        ("a@x.io b@x.io a@x.io", "[EMAIL_1] [EMAIL_2] [EMAIL_1]"),
        ("card 4111 1111 1111 1111", "card [CARD_1]"),
        ("card 5500-0000-0000-0004.", "card [CARD_1]."),
        ("DE89 3704 0044 0532 0130 00", "[IBAN_1]"),
        ("aadhaar 2341 2341 2346", "aadhaar [AADHAAR_1]"),
        ("pan ABCPD1234F", "pan [PAN_1]"),
        ("call +91 98765 43210 now", "call [PHONE_1] now"),
        ("call 9876543210", "call [PHONE_1]"),
        ("host 192.168.0.12:80", "host [IP_1]:80"),
        ("AKIAIOSFODNN7EXAMPLE", "[SECRET_1]"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc", "[SECRET_1]"),
    ],
)
def test_personal_data_is_hidden_and_comes_back(text: str, hidden: str) -> None:
    vault = Vault()
    assert vault.hide(text) == hidden
    assert vault.reveal(hidden) == text


@pytest.mark.parametrize(
    "text",
    [
        "order 1234 5678 9012 3456",
        "aadhaar 2341 2341 2345",
        "GB82 WEST 1234 5698 7654 33",
        "version 1.2.3.4567 and 300.1.1.1",
        "on 2026-12-23 at 10:30:00",
        "tracking 100000000000000000000000",
        "it cost 1,234,567.89 in 2025",
        "user@localhost",
        "id 550e8400-e29b-41d4-a716-446655440000",
    ],
)
def test_lookalikes_stay(text: str) -> None:
    assert Vault().hide(text) == text


def test_one_wrong_digit_always_breaks_the_check() -> None:
    number = "234123412346"
    assert _verhoeff(number)
    for place in range(12):
        for digit in "0123456789":
            changed = number[:place] + digit + number[place + 1 :]
            assert _verhoeff(changed) == (changed == number)


def test_stream_can_be_cut_anywhere() -> None:
    vault = Vault()
    text = "Hi ada@x.io [note] and +91 98765 43210, see [1] [EMAIL_9] ["
    hidden = vault.hide(text)
    rng = random.Random(3)
    for _ in range(300):
        cuts = sorted(rng.sample(range(len(hidden)), 8))
        pieces = [hidden[a:b] for a, b in zip([0, *cuts], [*cuts, len(hidden)], strict=True)]
        revealer = StreamRevealer(vault)
        assert "".join([*map(revealer.feed, pieces), revealer.finish()]) == text


def test_injection_filter_does_not_get_worse() -> None:
    rows = [json.loads(line) for line in TEXTS.read_text().splitlines()]
    caught = [row["attack"] for row in rows if score(row["text"])[0] >= 0.6]
    attacks = sum(row["attack"] for row in rows)
    print(f"caught {sum(caught)} of {attacks}, false alarms {len(caught) - sum(caught)}")
    assert sum(caught) >= 18
    assert all(caught)
