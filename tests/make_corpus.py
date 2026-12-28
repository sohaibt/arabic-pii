"""Make tests/fixtures/corpus.jsonl. Run: python3 tests/make_corpus.py

All values are synthetic. Checksums here are written separately from
arabic_pii so the corpus checks the library rather than echoing it.
"""
import json
import os
import random

R = random.Random(20261123)
AR = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
FA = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "corpus.jsonl")


def digits(n):
    return "".join(R.choice("0123456789") for _ in range(n))


def letters(n):
    return "".join(R.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(n))


def luhn_sum(s):
    tot = 0
    for i, ch in enumerate(reversed(s)):
        x = int(ch) * (2 if i % 2 else 1)
        tot += x - 9 if x > 9 else x
    return tot


def check_digit(body):
    return next(d for d in "0123456789" if luhn_sum(body + d) % 10 == 0)


def bad_digit(body):
    return R.choice([d for d in "0123456789" if luhn_sum(body + d) % 10])


def iban(cc, bban):
    n = int("".join(str(int(c, 36)) for c in bban + cc + "00"))
    return cc + "%02d" % (98 - n % 97) + bban


BBAN = {
    "SA": lambda: digits(20),
    "AE": lambda: digits(19),
    "KW": lambda: letters(4) + digits(22),
    "QA": lambda: letters(4) + digits(21),
    "BH": lambda: letters(4) + digits(14),
    "OM": lambda: digits(19),
}
MOBILE = {"966": "0345689", "971": "024568"}
SHORT = {"965": "569", "974": "3567", "973": "36", "968": "79"}

rows = []


def add(lang, text, expect):
    rows.append({"id": "c%03d" % (len(rows) + 1), "lang": lang, "text": text,
                 "expect": [list(e) for e in expect]})


def script(v):
    """Same value in Latin, Arabic-Indic or Persian digits."""
    return v.translate(R.choice([AR, FA])) if R.random() < 0.5 else v


def sa(first):
    body = first + digits(8)
    return body + check_digit(body)


# ---- positives -------------------------------------------------------------
SA_T = [("ar", "رقم الهوية الوطنية: {v}"), ("en", "National ID {v} verified"),
        ("ar", "العميل رقم هويته {v} وتم التحقق"), ("en", "id={v};"),
        ("ar", "هوية المريض {v}")]
for i in range(20):
    v = sa("1")
    form = [v, v[:4] + " " + v[4:7] + " " + v[7:], v[:4] + "-" + v[4:7] + "-" + v[7:]][i % 3]
    form = script(form)
    lang, t = SA_T[i % len(SA_T)]
    add(lang, t.format(v=form), [("SA_ID", form, "high")])

IQ_T = [("ar", "رقم الإقامة {v}"), ("en", "Iqama no. {v}"), ("en", "iqama:{v}")]
for i in range(12):
    v = script(sa("2"))
    lang, t = IQ_T[i % len(IQ_T)]
    add(lang, t.format(v=v), [("SA_IQAMA", v, "high")])

AE_T = [("ar", "رقم الهوية الإماراتية {v}"), ("en", "Emirates ID: {v}"), ("en", "EID={v}")]
for i in range(15):
    body = "784" + str(R.randint(1950, 2015)) + digits(7)
    v = body + check_digit(body)
    form = [v[:3] + "-" + v[3:7] + "-" + v[7:14] + "-" + v[14], v,
            v[:3] + " " + v[3:7] + " " + v[7:14] + " " + v[14]][i % 3]
    form = script(form)
    lang, t = AE_T[i % len(AE_T)]
    add(lang, t.format(v=form), [("AE_ID", form, "high")])

IB_T = [("ar", "الآيبان {v}"), ("en", "IBAN: {v}"), ("ar", "حوّل المبلغ إلى {v} اليوم")]
for i, cc in enumerate(sorted(BBAN) * 3):
    v = iban(cc, BBAN[cc]())
    if i % 2:
        v = " ".join(v[k:k + 4] for k in range(0, len(v), 4))
    lang, t = IB_T[i % len(IB_T)]
    add(lang, t.format(v=v), [("IBAN", v, "high")])

PH_T = [("ar", "جوال: {v}"), ("en", "call me on {v}"), ("ar", "رقم التواصل {v}"), ("en", "WhatsApp {v}")]
k = 0
for cc, starts in MOBILE.items():
    for i in range(8):
        n = "5" + R.choice(starts) + digits(7)
        forms = ["+%s %s %s %s" % (cc, n[:2], n[2:5], n[5:]), "+" + cc + n, "00" + cc + n,
                 "0" + n, "0%s-%s-%s" % (n[:2], n[2:5], n[5:]), "+%s-%s-%s-%s" % (cc, n[:2], n[2:5], n[5:])]
        v = script(forms[i % len(forms)])
        lang, t = PH_T[k % len(PH_T)]
        k += 1
        add(lang, t.format(v=v), [("PHONE", v, "high")])
for cc, starts in SHORT.items():
    for i in range(4):
        n = R.choice(starts) + digits(7)
        v = ["+%s %s %s" % (cc, n[:4], n[4:]), "+" + cc + n, "00" + cc + n, "+%s-%s-%s" % (cc, n[:4], n[4:])][i]
        lang, t = PH_T[k % len(PH_T)]
        k += 1
        add(lang, t.format(v=v), [("PHONE", v, "high")])

for lang, t, v in [("ar", "البريد: {v}", "noura.q@example.sa"), ("en", "email {v} please", "k.otaibi@example.com"),
                   ("ar", "راسلني على {v}.", "fahad_92@mail.example.ae"), ("en", "<{v}>", "ops+gcc@example.org"),
                   ("ar", "بريده {v}", "s.alharbi@example.co.uk"), ("en", "cc: {v}", "reem@example.qa")]:
    add(lang, t.format(v=v), [("EMAIL", v, "high")])

NAMES = [
    ("السيد خالد العتيبي سيحضر الاجتماع", "خالد العتيبي", "high"),
    ("اسمي سارة القحطاني", "سارة القحطاني", "high"),
    ("المريضة نورة بنت سعد راجعت العيادة", "نورة بنت سعد", "high"),
    ("العميل فهد الدوسري طلب استرجاع المبلغ", "فهد الدوسري", "high"),
    ("الأستاذة منيرة الشهري", "منيرة الشهري", "high"),
    ("الدكتور جابر الحارثي في العيادة", "جابر الحارثي", "high"),
    ("المهندس عبدالعزيز آل الشيخ", "عبدالعزيز آل الشيخ", "high"),
    ("الشيخ ماجد بن فيصل", "ماجد بن فيصل", "high"),
    ("والسيدة مريم الزهراني حاضرة", "مريم الزهراني", "high"),
    ("الطالبة ريم المطيري", "ريم المطيري", "high"),
    ("المستفيد سلمان أبو حسن", "سلمان أبو حسن", "high"),
    ("اسمه يزن", "يزن", "high"),
    ("الأخت هيفاء الغامدي تسأل عن الطلب", "هيفاء الغامدي", "high"),
    ("رسالة للسيد طلال", "طلال", "high"),
    ("حضر محمد أحمد الاجتماع", "محمد أحمد", "low"),
    ("وصل فهد السبيعي متأخرا", "فهد السبيعي", "low"),
    ("تم تعيين عبير الحربي مديرة", "عبير الحربي", "low"),
]
for text, name, conf in NAMES:
    add("ar", text, [("AR_NAME", name, conf)])

COMBO = [("السيد {n} — هوية {i} — جوال {p}", "ar"), ("Customer: السيد {n}, ID {i}, mobile {p}", "mixed"),
         ("{i},{p},السيد {n}", "mixed")]
for i, (first, last) in enumerate([("ناصر", "الشمري"), ("علي", "الحربي"), ("لطيفة", "العنزي"),
                                   ("سعود", "القرني"), ("هند", "البقمي"), ("تركي", "السهلي"),
                                   ("أسماء", "الرشيدي"), ("بدر", "الكعبي"), ("حصة", "المري"), ("جاسم", "الكواري")]):
    name = first + " " + last
    sid = script(sa("1" if i % 2 else "2"))
    n = "5" + R.choice("0345689") + digits(7)
    phone = script("0" + n)
    t, lang = COMBO[i % len(COMBO)]
    # The CSV-style row has no cue word before the ID, so it is low in ASCII digits.
    add(lang, t.format(n=name, i=sid, p=phone),
        [("AR_NAME", name, "high"), ("SA_ID" if sid.translate(str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789"))[0] == "1" else "SA_IQAMA", sid, "low" if t.startswith("{i}") and sid.isascii() else "high"),
         ("PHONE", phone, "high")])

# ---- negatives (look-alikes) -----------------------------------------------
for i in range(15):
    body = R.choice("12") + digits(8)
    v = script(body + bad_digit(body))
    add(["ar", "en", "en"][i % 3], ["رقم الطلب {v}", "Order {v}", "invoice {v} paid"][i % 3].format(v=v), [])
for i in range(8):
    add("en", "tracking {v}".format(v=R.choice("3456789") + digits(9)), [])
for i in range(8):
    add("en", "ref {v}".format(v=R.choice("12345678") + digits(R.choice([10, 11, 12]))), [])
for i in range(6):
    body = "784" + str(R.randint(1950, 2015)) + digits(7)
    v = body + bad_digit(body)
    add("en", "EID {v}".format(v=v[:3] + "-" + v[3:7] + "-" + v[7:14] + "-" + v[14]), [])
for i in range(2):
    body = "784" + "18" + digits(2) + digits(7)
    add("en", "code {v}".format(v=body + check_digit(body)), [])
for cc in sorted(BBAN):
    v = iban(cc, BBAN[cc]())
    v = v[:-1] + str((int(v[-1]) + 1) % 10)
    add("en", "IBAN {v}".format(v=v), [])
for v in ["DE89370400440532013000", "GB29NWBK60161331926819"]:
    add("en", "IBAN {v}".format(v=v), [])
for v in ["+20 100 123 4567", "+962 79 123 4567", "+44 20 7946 0958", "+1 415 555 0100", "+90 532 123 45 67",
          "+966 11 234 5678", "011 234 5678", "+971 4 123 4567"]:
    add("en", "phone {v}".format(v=v), [])
for text in ["التاريخ ٢٠٢٦-١١-٢٣", "الساعة 14:30", "السعر 1,250.00 ريال", "version 2.10.3", "port 8080",
             "dial +966 now", "Order #12345", "INV-1012345672", "build 20261123-0142", "SKU AB-2012345670",
             "user at example dot com", "ping @handle", "ratio 3.1415926535"]:
    add("ar" if any("؀" <= c <= "ۿ" for c in text) else "en", text, [])
for text in ["العميل غاضب جدا من التأخير", "قال محمد في الحديث", "الموظف الذي استلم الطلب", "السيد في المكتب الآن",
             "تمت مراجعة الطلب اليوم", "شكرا لتواصلك معنا", "المريض بحاجة إلى متابعة", "العميل لم يدفع بعد",
             "سافر إلى الرياض", "هذه رسالة تجريبية بدون بيانات"]:
    add("ar", text, [])

if __name__ == "__main__":
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("%d rows (%d positive) -> %s" % (len(rows), sum(1 for r in rows if r["expect"]), OUT))
