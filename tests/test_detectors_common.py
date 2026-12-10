"""Unit tests for the email and card detectors."""

import pytest

from spillcheck.detectors.common import detect_credit_card, detect_email, luhn_is_valid


def values(findings):
    return [f.value for f in findings]


# --- Email ------------------------------------------------------------------


@pytest.mark.parametrize("email", ["riya.shah@gmail.com", "a_b+tag@yahoo.co.in", "x1@rediffmail.com"])
def test_email_valid(email):
    assert values(detect_email(f"Mail {email}, thanks")) == [email]


@pytest.mark.parametrize("bad", ["riya.shah@gmail", "@gmail.com", "riya at gmail.com", "user@ybl"])
def test_email_invalid(bad):
    assert detect_email(bad) == []


# --- Luhn -------------------------------------------------------------------


def test_luhn_known_vectors():
    assert luhn_is_valid("4111111111111111")  # standard Visa test number
    assert luhn_is_valid("79927398713")  # textbook example
    assert not luhn_is_valid("4111111111111112")
    assert not luhn_is_valid("4111 1111")  # non-digits rejected


# --- Card -------------------------------------------------------------------


@pytest.mark.parametrize(
    "card",
    [
        "4111111111111111",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "4222222222222",  # 13 digits
        "6011000990139424",  # Discover-style test number
        "4000000000000000006",  # 19 digits
    ],
)
def test_card_valid(card):
    assert luhn_is_valid(card.replace(" ", "").replace("-", ""))
    assert values(detect_credit_card(f"card {card} expires")) == [card]


def test_card_bad_luhn_rejected():
    # Shaped like a card, check digit wrong: the fixtures' "Linked txn" near-miss.
    assert detect_credit_card("Linked txn 4111111111111112") == []
    assert detect_credit_card("Linked txn 4111 1111 1111 1112") == []


def test_card_length_limits():
    assert detect_credit_card("411111111111") == []  # 12 digits: too short
    assert detect_credit_card("41111111111111111111") == []  # 20 digits: too long
