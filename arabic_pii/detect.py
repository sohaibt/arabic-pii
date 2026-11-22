"""Structured recognizers for Arabic and GCC personal data."""
import re

# Arabic-Indic and Persian digits map to ASCII, Unicode dashes to "-".
# Every mapping is one character to one character, so offsets in the
# normalised text are offsets in the original text.
_TABLE = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹‐‑‒–—−",
    "0123456789" "0123456789" "------",
)


def normalize(text):
    """Return text with digits and dashes in ASCII form, same length."""
    return text.translate(_TABLE)


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban):
    s = re.sub(r"[\s-]", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", s):
        return False
    s = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1
