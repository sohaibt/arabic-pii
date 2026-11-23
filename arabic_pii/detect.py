"""Structured recognizers for Arabic and GCC personal data."""
import re

from .names import find_names, fold

# Arabic-Indic and Persian digits map to ASCII, Unicode dashes to "-",
# bidi marks (LRM, RLM, ALM) and no-break spaces to " ", so a number
# copied from an Arabic app with marks inside it is still one number.
# Every mapping is one character to one character, so offsets in the
# normalised text are offsets in the original text.
_TABLE = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹‐‑‒–—−" "\u200e\u200f\u061c\u00a0\u202f",
    "0123456789" "0123456789" "------" "     ",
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


class Finding:
    """One match. text is the original slice; key is its canonical form."""

    __slots__ = ("type", "start", "end", "text", "confidence", "key")

    def __init__(self, type, start, end, text, confidence, key):
        self.type, self.start, self.end = type, start, end
        self.text, self.confidence, self.key = text, confidence, key

    def __repr__(self):
        return "Finding(%s, %d, %d, %s)" % (self.type, self.start, self.end, self.confidence)


_IBAN_LEN = {"SA": 24, "AE": 23, "KW": 30, "QA": 29, "BH": 22, "OM": 23}
_IBAN = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join("%s[0-9]{2}(?:[ -]?[A-Za-z0-9]){%d}" % (cc, n - 4) for cc, n in _IBAN_LEN.items())
    + r")(?![A-Za-z0-9])",
    re.I,
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
# A run of digit groups split by single spaces or dashes, maybe after "+".
# Not glued to a letter code like "INV-".
_CHUNK = re.compile(r"(?<![0-9A-Za-z+])(?<![A-Za-z]-)\+?[0-9]+(?:[ -][0-9]+)*(?![0-9A-Za-z])")
_INTL = re.compile(
    r"9660?5[0-9]{8}|9710?5[024568][0-9]{7}|965[569][0-9]{7}"
    r"|974[3567][0-9]{7}|973[36][0-9]{7}|968[79][0-9]{7}"
)


def _classify(d, plus):
    if not plus:
        if len(d) == 10 and d[0] in "12" and luhn_ok(d):
            return "SA_ID" if d[0] == "1" else "SA_IQAMA"
        if len(d) == 15 and d.startswith("784") and d[3:5] in ("19", "20") and luhn_ok(d):
            return "AE_ID"
        if len(d) == 10 and d.startswith("05"):
            return "PHONE"
        if d.startswith("00"):
            d = d[2:]
    if _INTL.fullmatch(d):
        return "PHONE"
    return None


def _number_spans(norm):
    """Yield (type, start, end) for IDs and phones inside digit runs."""
    for m in _CHUNK.finditer(norm):
        run = m.group()
        groups = [(g.start(), g.end()) for g in re.finditer(r"[0-9]+", run)]
        first = 0
        if run.startswith("+"):
            # A "+" run is one phone number. If it is not a GCC mobile,
            # leave the whole run alone; if it is, look on after it.
            digits, best = "", None
            for j, (a, b) in enumerate(groups):
                digits += run[a:b]
                if len(digits) > 15:
                    break
                if _classify(digits, True):
                    best = j
            if best is None:
                continue
            yield "PHONE", m.start(), m.start() + groups[best][1]
            first = best + 1
        # ponytail: O(groups^2) per run, capped at 15 digits; fine for text.
        for i in range(first, len(groups)):
            digits = ""
            for j in range(i, len(groups)):
                digits += run[groups[j][0]:groups[j][1]]
                if len(digits) > 15:
                    break
                kind = _classify(digits, False)
                if kind:
                    yield kind, m.start() + groups[i][0], m.start() + groups[j][1]


# A bare 10-digit number that passes Luhn is too common to call an ID on
# its own: one in ten Unix timestamps does. Saudi IDs and Iqamas are high
# confidence only with a cue word shortly before them, otherwise low.
_ID_CUE = re.compile(
    r"هوي[ةته]|اقام[ةته]|سجل مدني|الاحوال|حفيظ[ةه]"
    r"|\b(?:id|iqama|iqamah|national|identity|nin|resident|residence|residency)\b",
    re.I,
)
_CUED = ("SA_ID", "SA_IQAMA")


def _confidence(type, norm, start):
    if type in _CUED and not _ID_CUE.search(fold(norm[max(0, start - 40):start])):
        return "low"
    return "high"


def _resolve(found):
    """Keep the earliest, then longest, of overlapping findings."""
    found.sort(key=lambda f: (f.start, f.start - f.end))
    kept, end = [], -1
    for f in found:
        if f.start >= end:
            kept.append(f)
            end = f.end
    return kept


def scan(text, min_confidence="low"):
    """Return non-overlapping Findings in text order."""
    norm = normalize(text)
    spans = [("IBAN", m.start(), m.end()) for m in _IBAN.finditer(norm) if iban_ok(m.group())]
    spans += [("EMAIL", m.start(), m.end()) for m in _EMAIL.finditer(norm)]
    spans += list(_number_spans(norm))
    found = [
        Finding(t, s, e, text[s:e], _confidence(t, norm, s), re.sub(r"[ -]", "", norm[s:e]).upper())
        for t, s, e in spans
    ]
    for s, e, conf in find_names(text):
        found.append(Finding("AR_NAME", s, e, text[s:e], conf, " ".join(fold(text[s:e]).split())))
    found = _resolve(found)
    if min_confidence == "high":
        found = [f for f in found if f.confidence == "high"]
    return found
