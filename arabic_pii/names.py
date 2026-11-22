"""Arabic name detection from cue words and a small bundled name list."""
import re

_WORD = re.compile(r"[ء-غـ-ٰٟ-ۓ]+")
_MARKS = re.compile(r"[ً-ٰٟـ]")
_ALEF = str.maketrans("أإآٱ", "اااا")


def fold(word):
    """Drop tashkeel and tatweel, unify alef forms. For lookups only."""
    return _MARKS.sub("", word).translate(_ALEF)


def _set(words):
    return set(fold(w) for w in words.split())


# Titles: any word after them is taken as a name.
TITLES = _set(
    "السيد السيدة الأستاذ الأستاذة الدكتور الدكتورة المهندس المهندسة "
    "الشيخ الشيخة الأخ الأخت اسمي اسمه اسمها"
)
# Roles: the next word must be a known name or be followed by a name part.
ROLES = _set(
    "المريض المريضة العميل العميلة الموظف الموظفة الطالب الطالبة "
    "المستخدم المستفيد المستفيدة المراجع المراجعة"
)
# Family prefixes: always joined to the word after them.
PREFIXES = _set("بن بنت ابن أبو أبي أم آل عبد")
GIVEN = _set(
    "محمد أحمد عبدالله عبدالرحمن عبدالعزيز عبدالملك خالد سعد سعود فهد فيصل "
    "سلطان ناصر علي عمر يوسف إبراهيم صالح سلمان تركي ماجد بندر نايف مشعل "
    "حمد راشد سعيد حسن حسين مصطفى طارق ياسر وليد زياد هشام منصور عادل سالم "
    "ماهر يزن مازن نواف عثمان أنس بدر حمزة جاسم مبارك "
    "سارة فاطمة نورة مريم عائشة هند ريم لطيفة منيرة حصة نوف دانة شهد لمى "
    "جود رنا ليلى أمل هيفاء أسماء خديجة زينب هدى منى عبير غادة رهف شيخة "
    "موزة العنود الجوهرة"
)
STOP = _set(
    "في من إلى على عن مع الذي التي الذين اللذين اللتين هو هي هم لم لن قد "
    "كان كانت رقم أو ثم هذا هذه ذلك تلك يوم اليوم غدا أمس و لا ما أنه أنها "
    "الآن أيضا جدا بعد قبل عند حتى كل بعض غير"
)


def _cue(w):
    """Return 'title', 'role' or None, allowing an attached و / ف / ل / ب."""
    for cand in (w, w[1:] if w[:1] in "وف" else "", "ال" + w[2:] if w.startswith("لل") else ""):
        if cand in TITLES:
            return "title"
        if cand in ROLES:
            return "role"
    return None


def _nisba(w):
    """Family names like القحطاني: ال + word + ي."""
    return len(w) >= 5 and w.startswith("ال") and w.endswith("ي") and w not in STOP


def find_names(text):
    """Return (start, end, confidence) for each Arabic name found."""
    toks = [(m.start(), m.end(), fold(m.group())) for m in _WORD.finditer(text)]

    def adjacent(i, j):
        if j >= len(toks):
            return False
        gap = text[toks[i][1]:toks[j][0]]
        return gap != "" and gap.strip(" \t") == ""

    def ok_word(j):
        return toks[j][2] not in STOP and not _cue(toks[j][2])

    def span(k, max_words=6):
        """Last token index of a name starting at token k."""
        j, n = k, 1
        if toks[k][2] in PREFIXES and adjacent(k, k + 1) and toks[k + 1][2] not in STOP:
            j, n = k + 1, 2
        while n < max_words and adjacent(j, j + 1):
            w = toks[j + 1][2]
            if w in PREFIXES and adjacent(j + 1, j + 2) and toks[j + 2][2] not in STOP:
                j, n = j + 2, n + 2
            elif w in GIVEN or _nisba(w):
                j, n = j + 1, n + 1
            else:
                break
        return j

    out, i = [], 0
    while i < len(toks):
        cue = _cue(toks[i][2])
        if cue and adjacent(i, i + 1) and ok_word(i + 1):
            k = i + 1
            j = span(k)
            if cue == "title" or toks[k][2] in GIVEN or j > k:
                out.append((toks[k][0], toks[j][1], "high"))
                i = j + 1
                continue
        elif toks[i][2] in GIVEN:
            j = span(i)
            if j > i:
                out.append((toks[i][0], toks[j][1], "low"))
                i = j + 1
                continue
        i += 1
    return out
