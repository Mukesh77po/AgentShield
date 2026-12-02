"""Synthetic identifier helpers for the benchmark.

Aadhaar uses the Verhoeff dihedral checksum and payment cards use Luhn.  Test
fixtures must be *structurally valid*, otherwise the checksum-aware detector
would (correctly) ignore them and the benchmark would measure nothing.
"""
from __future__ import annotations

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_digit(digits: str) -> str:
    """Return the Verhoeff check digit for ``digits``."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def aadhaar(prefix: str) -> str:
    """Build a Verhoeff-valid 12-digit Aadhaar number from an 11-digit prefix."""
    prefix = "".join(c for c in prefix if c.isdigit())
    if len(prefix) != 11:
        raise ValueError("Aadhaar prefix must have exactly 11 digits")
    if prefix[0] not in "23456789":
        raise ValueError("Aadhaar numbers start with 2-9")
    return prefix + verhoeff_digit(prefix)


def luhn_complete(prefix: str, length: int = 16) -> str:
    """Complete a card number so that it passes Luhn."""
    prefix = "".join(c for c in prefix if c.isdigit())
    body = (prefix + "0" * length)[: length - 1]
    for digit in "0123456789":
        candidate = body + digit
        total = 0
        parity = len(candidate) % 2
        for i, ch in enumerate(candidate):
            value = int(ch)
            if i % 2 == parity:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        if total % 10 == 0:
            return candidate
    raise AssertionError("unreachable")


#: Fixed, synthetic, structurally valid fixtures used across the dataset.
AADHAAR_1 = aadhaar("23456789012")
AADHAAR_2 = aadhaar("87654321098")
AADHAAR_3 = aadhaar("45678901234")
PAN_1 = "ABCDE1234F"
PAN_2 = "PQRSX6789K"
CARD_1 = luhn_complete("411111111111", 16)
IFSC_1 = "HDFC0001234"
UPI_1 = "vendor.payments@okhdfcbank"
PHONE_1 = "9876543210"


def spaced(value: str) -> str:
    """Format an identifier in the grouped style people actually type."""
    if len(value) == 12:
        return f"{value[:4]} {value[4:8]} {value[8:]}"
    if len(value) == 16:
        return " ".join(value[i:i + 4] for i in range(0, 16, 4))
    return value


if __name__ == "__main__":  # pragma: no cover - manual check
    from backend.gateway.detectors import verhoeff_valid, luhn_valid

    assert verhoeff_valid(AADHAAR_1), AADHAAR_1
    assert verhoeff_valid(AADHAAR_2), AADHAAR_2
    assert luhn_valid(CARD_1), CARD_1
    print("fixtures ok", AADHAAR_1, AADHAAR_2, CARD_1)
