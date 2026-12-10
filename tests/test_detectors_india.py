"""Unit tests for Aadhaar, PAN, phone and IFSC detectors."""

import pytest

from spillcheck.detectors.india import (
    detect_aadhaar,
    detect_ifsc,
    detect_pan,
    detect_phone,
    verhoeff_check_digit,
    verhoeff_is_valid,
)

# A valid Aadhaar-shaped number: payload + its Verhoeff check digit.
PAYLOAD = "23456789012"
VALID_AADHAAR = PAYLOAD + str(verhoeff_check_digit(PAYLOAD))  # "234567890124"
BAD_AADHAAR = VALID_AADHAAR[:-1] + str((int(VALID_AADHAAR[-1]) + 1) % 10)


def values(findings):
    return [f.value for f in findings]


# --- Verhoeff ---------------------------------------------------------------


def test_verhoeff_known_vector():
    # Classic textbook example: 236 -> check digit 3.
    assert verhoeff_check_digit("236") == 3
    assert verhoeff_is_valid("2363")
    assert not verhoeff_is_valid("2364")


def test_verhoeff_catches_adjacent_transposition():
    swapped = VALID_AADHAAR[:3] + VALID_AADHAAR[4] + VALID_AADHAAR[3] + VALID_AADHAAR[5:]
    assert verhoeff_is_valid(VALID_AADHAAR)
    assert not verhoeff_is_valid(swapped)


def test_verhoeff_rejects_non_digits():
    assert not verhoeff_is_valid("2345 6789")


# --- Aadhaar ----------------------------------------------------------------


@pytest.mark.parametrize(
    "fmt",
    [
        VALID_AADHAAR,
        f"{VALID_AADHAAR[:4]} {VALID_AADHAAR[4:8]} {VALID_AADHAAR[8:]}",
        f"{VALID_AADHAAR[:4]}-{VALID_AADHAAR[4:8]}-{VALID_AADHAAR[8:]}",
    ],
)
def test_aadhaar_valid_formats(fmt):
    assert values(detect_aadhaar(f"My Aadhaar is {fmt}.")) == [fmt]


def test_aadhaar_bad_verhoeff_rejected():
    assert detect_aadhaar(f"Internal ref {BAD_AADHAAR}") == []


@pytest.mark.parametrize("first", ["0", "1"])
def test_aadhaar_first_digit_0_or_1_rejected(first):
    payload = first + PAYLOAD[1:]
    number = payload + str(verhoeff_check_digit(payload))
    assert detect_aadhaar(number) == []


def test_aadhaar_not_cut_out_of_longer_number():
    # 13 digits: no 12-digit window may be extracted from it.
    assert detect_aadhaar(VALID_AADHAAR + "7") == []
    assert detect_aadhaar("9" + VALID_AADHAAR) == []


def test_aadhaar_not_matched_after_plus():
    # "+" + 12 digits is an international phone number, even if Verhoeff passes.
    assert detect_aadhaar("+" + VALID_AADHAAR) == []


# --- PAN --------------------------------------------------------------------


def test_pan_valid():
    assert values(detect_pan("PAN: ABCPK1234Z")) == ["ABCPK1234Z"]


@pytest.mark.parametrize("bad", ["ABCXK1234Z", "abcpk1234z", "ABCPK123Z", "ABCPK12345"])
def test_pan_invalid(bad):
    # X is not a holder type; lowercase, too short, digit at the end.
    assert detect_pan(bad) == []


# --- Phone ------------------------------------------------------------------


@pytest.mark.parametrize(
    "phone",
    [
        "9876543210",
        "+919876543210",
        "+91 9876543210",
        "+91-9876543210",
        "09876543210",
        "91 98765 43210",
        "91-9876543210",
        "98765 43210",
        "987-654-3210",
    ],
)
def test_phone_valid(phone):
    assert values(detect_phone(f"Call me on {phone} today")) == [phone]


def test_phone_first_digit_must_be_6_to_9():
    assert detect_phone("5876543210") == []


def test_phone_contiguous_91_prefix_not_matched():
    # A 12-digit reference starting 91 + 6-9 must NOT become a phone.
    assert detect_phone("Internal ref 918146270482") == []


def test_phone_not_cut_out_of_longer_numbers():
    assert detect_phone("ref 847525534192") == []  # 12 digits
    assert detect_phone("card 5564 8350 3056 4138") == []  # grouped card
    assert detect_phone("txn 5724238849696532") == []  # 16 digits


# --- IFSC -------------------------------------------------------------------


def test_ifsc_valid():
    assert values(detect_ifsc("IFSC HDFC0U5BHXT")) == ["HDFC0U5BHXT"]


@pytest.mark.parametrize("bad", ["HDFC1U5BHXT", "HDF0U5BHXT", "HDFC0U5BHXTX"])
def test_ifsc_invalid(bad):
    # 5th char not 0, bank code too short, too long.
    assert detect_ifsc(bad) == []
