"""O(1) Verhoeff checksum used by UIDAI for Aadhaar.

The fast path never leaves RAM: multiplication / permutation tables are
module-level tuples so CPython can load them from interned constants.
"""

from __future__ import annotations

# Multiplication table
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Permutation table
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def checksum_digit(body: str) -> int:
    """Return the Verhoeff check digit for a digit-string *without* the check digit."""
    c = 0
    # The check digit occupies position 0 (rightmost) so the body starts at i=1.
    for i, ch in enumerate(reversed(body), start=1):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return _INV[c]


def verify(number: str) -> bool:
    """True iff `number` (digits only) is a valid Verhoeff string."""
    if not number or not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def complete(body: str) -> str:
    """Append a Verhoeff check digit."""
    return body + str(checksum_digit(body))


def is_aadhaar(number: str) -> bool:
    """Aadhaar: 12 digits, first digit 2-9, Verhoeff valid."""
    if len(number) != 12 or not number.isdigit():
        return False
    if number[0] < "2":
        return False
    return verify(number)
