import unittest

from arabic_pii.detect import scan


def names(text):
    return [(f.text, f.confidence) for f in scan(text) if f.type == "AR_NAME"]


class NameTest(unittest.TestCase):
    def test_title_cue_is_high(self):
        self.assertEqual(names("السيد خالد العتيبي سيحضر غدا"), [("خالد العتيبي", "high")])
        self.assertEqual(names("اسمي سارة"), [("سارة", "high")])
        self.assertEqual(names("الأستاذة هند"), [("هند", "high")])

    def test_unknown_name_after_title(self):
        self.assertEqual(names("السيد مُحَمَّد"), [("مُحَمَّد", "high")])
        self.assertEqual(names("الدكتور جابر"), [("جابر", "high")])

    def test_family_prefixes(self):
        self.assertEqual(
            names("المريضة نورة بنت سعد القحطاني راجعت العيادة"),
            [("نورة بنت سعد القحطاني", "high")],
        )
        self.assertEqual(
            names("العميل محمد بن عبدالله آل سعود اتصل"),
            [("محمد بن عبدالله آل سعود", "high")],
        )
        self.assertEqual(names("السيد أبو خالد"), [("أبو خالد", "high")])

    def test_cue_word_after_family_prefix(self):
        self.assertEqual(names("المهندس عبدالعزيز آل الشيخ"), [("عبدالعزيز آل الشيخ", "high")])

    def test_attached_prefix_on_cue(self):
        self.assertEqual(names("والسيد ناصر الشمري"), [("ناصر الشمري", "high")])
        self.assertEqual(names("رسالة للسيد فهد"), [("فهد", "high")])

    def test_list_only_is_low(self):
        self.assertEqual(names("وصل فهد الدوسري إلى المكتب"), [("فهد الدوسري", "low")])
        self.assertEqual(names("حضر محمد أحمد"), [("محمد أحمد", "low")])

    def test_no_name(self):
        self.assertEqual(names("العميل غاضب جدا"), [])
        self.assertEqual(names("العميل الذي اتصل"), [])
        self.assertEqual(names("السيد في المكتب"), [])
        self.assertEqual(names("قال محمد"), [])
        self.assertEqual(names("محمد على الطاولة"), [])

    def test_punctuation_stops_name(self):
        self.assertEqual(names("السيد خالد، العتيبي"), [("خالد", "high")])

    def test_mixed_line(self):
        found = scan("Customer: السيد علي الحربي, ID 1012345672")
        self.assertEqual([f.type for f in found], ["AR_NAME", "SA_ID"])

    def test_min_confidence(self):
        self.assertEqual(scan("وصل فهد الدوسري", min_confidence="high"), [])


if __name__ == "__main__":
    unittest.main()
