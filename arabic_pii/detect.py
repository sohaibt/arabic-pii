"""Structured recognizers for Arabic and GCC personal data."""
import re

from .names import find_names, fold

# Arabic-Indic and Persian digits map to ASCII, Unicode dashes to "-",
# bidi and zero-width marks and no-break spaces to " ", so a number
# copied from an Arabic app with marks inside it is still one number.
# Every mapping is one character to one character, so offsets in the
# normalised text are offsets in the original text.
_TABLE = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹‐‑‒–—−" "\u200e\u200f\u061c\u00a0\u202f"
    "\u200b\u200c\u200d\u2060\ufeff\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069",
    "0123456789" "0123456789" "------" + " " * 19,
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
# 64 is the longest local part RFC 5321 allows. Without a limit, a long
# unbroken run (base64, minified code) takes quadratic time.
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
# A run of digit groups split by single spaces or dashes, maybe after "+".
# Not glued to a letter code like "INV-".
_CHUNK = re.compile(r"(?<![0-9A-Za-z+])(?<![A-Za-z]-)\+?[0-9]+(?:[ -][0-9]+)*(?![0-9A-Za-z])")
_INTL = re.compile(
    r"9660?5[0-9]{8}|9710?5[024568][0-9]{7}|965(?:[569][0-9]|41)[0-9]{6}"
    r"|974[3567][0-9]{7}|973[36][0-9]{7}|968[79][0-9]{7}"
)


def _opt_parens(x):
    return r"(?:\(%s\)|%s)" % (x, x)


# Mobiles written with brackets or dots, like (050) 123-4567. Dots are read
# only in these fixed shapes, so versions and IP addresses are left alone.
_SEP = "[ .-]?"
_PHONE_FMT = re.compile(
    r"(?<![0-9A-Za-z+.])(?<![A-Za-z]-)(?:(?:"
    + _opt_parens(r"(?:\+|00)?(?:966|971)") + _SEP + r"(?:\(0\)" + _SEP + ")?" + _opt_parens("0?5[0-9]")
    + "|" + _opt_parens("05[0-9]") + ")" + _SEP + "[0-9]{3}" + _SEP + "[0-9]{4}"
    + "|" + _opt_parens(r"(?:\+|00)?(?:965|968|973|974)") + _SEP + _opt_parens("[0-9]{4}") + _SEP + "[0-9]{4}"
    + r")(?![0-9A-Za-z]|\.[0-9])"
)
_FOREIGN_CODE = re.compile(r"\+[0-9]{1,4}[ .-]?$")


def _formatted_phones(norm):
    """Yield (start, end) of mobiles that need the brackets-or-dots pattern."""
    for m in _PHONE_FMT.finditer(norm):
        run = m.group()
        if not re.search(r"[(.]", run) or _FOREIGN_CODE.search(norm[max(0, m.start() - 6):m.start()]):
            continue
        if _classify(re.sub(r"[^0-9]", "", run), "+" in run) == "PHONE":
            yield m.start(), m.end()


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
# confidence with a cue word shortly before them, or when written in Arabic
# or Persian digits (timestamps and order IDs in code are not), otherwise low.
# _EDGE lets a cue sit inside national_id or iqamaNumber. "id" itself needs a
# real word boundary, because user_id and order_id are not national IDs.
_EDGE = r"(?:\b|(?<=_)|(?=_)|(?-i:(?<=[a-z])(?=[A-Z])))"
_ID_CUE = re.compile(
    r"هوي[ةته]|اقام[ةته]|سجل مدني|الاحوال|حفيظ[ةه]"
    r"|\bid(?:_?(?:number|num|no))?\b"
    r"|" + _EDGE + r"(?:iqamah?|national|nationalid|identity|nin|resident|residence|residency)" + _EDGE,
    re.I,
)
_CUED = ("SA_ID", "SA_IQAMA")
_EASTERN_DIGIT = re.compile("[٠-٩۰-۹]")


def _confidence(type, text, norm, start, end, before):
    if type not in _CUED or _EASTERN_DIGIT.search(text, start, end):
        return "high"
    window = (before + " " + norm[max(0, start - 40):start])[-40:]
    return "high" if _ID_CUE.search(fold(window)) else "low"


def _key(type, value):
    """Canonical form. Dashes and dots are part of an email address."""
    return (value if type == "EMAIL" else re.sub(r"[ ().-]", "", value)).upper()


def _resolve(found):
    """Keep the earliest, then longest, of overlapping findings."""
    found.sort(key=lambda f: (f.start, f.start - f.end))
    kept, end = [], -1
    for f in found:
        if f.start >= end:
            kept.append(f)
            end = f.end
    return kept


def scan(text, min_confidence="low", before=""):
    """Return non-overlapping Findings in text order.

    before is text that comes just ahead of this one, such as a JSON key.
    It is read for cue words only.
    """
    norm = normalize(text)
    spans = [("IBAN", m.start(), m.end()) for m in _IBAN.finditer(norm) if iban_ok(m.group())]
    spans += [("EMAIL", m.start(), m.end()) for m in _EMAIL.finditer(norm)]
    spans += list(_number_spans(norm))
    spans += [("PHONE", s, e) for s, e in _formatted_phones(norm)]
    found = [
        Finding(t, s, e, text[s:e], _confidence(t, text, norm, s, e, before), _key(t, norm[s:e]))
        for t, s, e in spans
    ]
    for s, e, conf in find_names(text):
        found.append(Finding("AR_NAME", s, e, text[s:e], conf, " ".join(fold(text[s:e]).split())))
    found = _resolve(found)
    if min_confidence == "high":
        found = [f for f in found if f.confidence == "high"]
    return found
