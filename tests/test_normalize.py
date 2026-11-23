import unittest

from arabic_pii.detect import iban_ok, luhn_ok, normalize


class NormalizeTest(unittest.TestCase):
    def test_arabic_indic_and_persian_digits(self):
        self.assertEqual(normalize("رقم ١٠١٢٣ و ۴۵۶"), "رقم 10123 و 456")

    def test_length_is_kept(self):
        text = "هوية: ١٠١٢٣٤٥٦٧٨ ok ۰۵۰"
        self.assertEqual(len(normalize(text)), len(text))

    def test_unicode_dashes_become_hyphen(self):
        self.assertEqual(normalize("784–1990"), "784-1990")

    def test_bidi_marks_and_nbsp_split_numbers(self):
        from arabic_pii.detect import scan
        for sep in ("\u200e", "\u200f", "\u061c", "\u00a0", "\u202f"):
            text = "الهوية 10123" + sep + "45672"
            self.assertEqual([(f.type, f.text) for f in scan(text)], [("SA_ID", text[7:])])


class ChecksumTest(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("1000000008"))
        self.assertFalse(luhn_ok("1000000009"))
        self.assertTrue(luhn_ok("79927398713"))

    def test_iban(self):
        self.assertTrue(iban_ok("SA0380000000608010167519"))
        self.assertTrue(iban_ok("AE070331234567890123456"))
        self.assertFalse(iban_ok("SA0380000000608010167518"))
        self.assertTrue(iban_ok("sa03 8000 0000 6080 1016 7519"))


if __name__ == "__main__":
    unittest.main()
