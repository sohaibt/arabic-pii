import time
import unittest

from arabic_pii.detect import scan


def hits(text):
    return [(f.type, f.text) for f in scan(text)]


class SaudiIdTest(unittest.TestCase):
    def test_national_id_and_iqama(self):
        self.assertEqual(hits("الهوية 1012345672"), [("SA_ID", "1012345672")])
        self.assertEqual(hits("iqama: 2012345670."), [("SA_IQAMA", "2012345670")])

    def test_arabic_indic_digits_keep_offsets(self):
        text = "رقم الهوية ١٠١٢٣٤٥٦٧٢ شكرا"
        [f] = scan(text)
        self.assertEqual(f.type, "SA_ID")
        self.assertEqual(text[f.start:f.end], "١٠١٢٣٤٥٦٧٢")
        self.assertEqual(f.key, "1012345672")

    def test_spaced_and_dashed_groups(self):
        self.assertEqual(hits("ID 101 234 5672"), [("SA_ID", "101 234 5672")])
        self.assertEqual(hits("ID 1012-345-672"), [("SA_ID", "1012-345-672")])

    def test_bad_checksum_and_lookalikes(self):
        self.assertEqual(hits("order 1012345673"), [])
        self.assertEqual(hits("ref 3012345678"), [])
        self.assertEqual(hits("ts 10123456721"), [])
        self.assertEqual(hits("x1012345672"), [])
        self.assertEqual(hits("INV-1012345672"), [])

    def test_two_values_side_by_side(self):
        self.assertEqual(
            hits("1012345672 0501234567"),
            [("SA_ID", "1012345672"), ("PHONE", "0501234567")],
        )


class EmiratesIdTest(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(hits("EID 784-1990-1234567-6"), [("AE_ID", "784-1990-1234567-6")])
        self.assertEqual(hits("EID 784199012345676"), [("AE_ID", "784199012345676")])

    def test_bad_checksum(self):
        self.assertEqual(hits("784-1990-1234567-5"), [])


class IbanTest(unittest.TestCase):
    def test_all_gcc_countries(self):
        for iban in [
            "SA0380000000608010167519",
            "AE070331234567890123456",
            "KW81CBKU0000000000001234560101",
            "QA58DOHB00001234567890ABCDEFG",
            "BH50NBOB00001299123456",
            "OM810180000001299123456",
        ]:
            self.assertEqual(hits("iban " + iban + " ok"), [("IBAN", iban)])

    def test_grouped(self):
        self.assertEqual(
            hits("IBAN: SA03 8000 0000 6080 1016 7519"),
            [("IBAN", "SA03 8000 0000 6080 1016 7519")],
        )

    def test_bad_checksum_and_other_countries(self):
        self.assertEqual(hits("SA0380000000608010167518"), [])
        self.assertEqual(hits("DE89370400440532013000"), [])


class PhoneTest(unittest.TestCase):
    def test_international(self):
        for p in [
            "+966 50 123 4567",
            "+966501234567",
            "00966501234567",
            "+971 50 123 4567",
            "+971-55-123-4567",
            "+965 5000 1234",
            "+974 3312 3456",
            "+973 3612 3456",
            "+968 9212 3456",
        ]:
            self.assertEqual(hits("call " + p), [("PHONE", p)], p)

    def test_local(self):
        self.assertEqual(hits("جوال ٠٥٠١٢٣٤٥٦٧"), [("PHONE", "٠٥٠١٢٣٤٥٦٧")])
        self.assertEqual(hits("mob 050-123-4567"), [("PHONE", "050-123-4567")])

    def test_brackets_and_dots(self):
        for p in ["(050) 123-4567", "050.123.4567", "+966 (50) 123 4567", "+966 (0)50 123 4567",
                  "(+971) 50 123 4567", "+965.5000.1234", "٠٥٠.١٢٣.٤٥٦٧"]:
            self.assertEqual(hits("call " + p + "."), [("PHONE", p)], p)
        self.assertEqual(hits("(0501234567)"), [("PHONE", "0501234567")])
        self.assertEqual(scan("(050) 123-4567")[0].key, "0501234567")

    def test_dots_and_brackets_that_are_not_gcc_mobiles(self):
        for text in ["10.123.45.672", "v1.012.345.672", "050.123.4567.89", "+20 (050) 123 4567",
                     "f(050) 123", "1012.345.672"]:
            self.assertEqual(hits(text), [], text)

    def test_kuwait_41(self):
        self.assertEqual(hits("+96541234567"), [("PHONE", "+96541234567")])

    def test_not_phones(self):
        self.assertEqual(hits("+20 100 123 4567"), [])
        self.assertEqual(hits("+966 11 123 4567"), [])
        self.assertEqual(hits("0401234567"), [])

    def test_foreign_number_hides_no_id(self):
        self.assertEqual(hits("+44 20 7946 0958"), [])

    def test_id_after_phone_in_same_run(self):
        self.assertEqual(
            hits("+966 50 123 4567 1012345672"),
            [("PHONE", "+966 50 123 4567"), ("SA_ID", "1012345672")],
        )


class EmailTest(unittest.TestCase):
    def test_email(self):
        self.assertEqual(hits("راسلني على sara.q@example.com."), [("EMAIL", "sara.q@example.com")])


    def test_dashes_and_dots_make_different_keys(self):
        keys = {f.key for f in scan("ab@x.co a-b@x.co a.b@x.co")}
        self.assertEqual(len(keys), 3)

    def test_long_unbroken_text_is_fast(self):
        # Took minutes when the pattern was quadratic.
        start = time.perf_counter()
        self.assertEqual(hits("a" * 500_000), [])
        self.assertLess(time.perf_counter() - start, 10)


class FindingTest(unittest.TestCase):
    def test_cue_inside_a_field_name(self):
        for text in ("national_id=1012345672", "nationalId: 1012345672", '{"iqama_number": "2012345670"}',
                     "customerIqama=2012345670", "NATIONAL_ID=1012345672", "id_number 1012345672"):
            self.assertEqual([f.confidence for f in scan(text)], ["high"], text)
        for text in ("user_id=1012345672", "orderId=1012345672", "international 1012345672"):
            self.assertEqual([f.confidence for f in scan(text)], ["low"], text)

    def test_eastern_digits_are_high_without_a_cue(self):
        for text in ("echo ١٠١٢٣٤٥٦٧٢", "echo ۱۰۱۲۳۴۵۶۷۲"):
            self.assertEqual([f.confidence for f in scan(text)], ["high"], text)

    def test_before_is_only_read_for_cues(self):
        [f] = scan("1012345672", "high", before="national_id")
        self.assertEqual((f.start, f.end), (0, 10))
        self.assertEqual(scan("1012345672", "high", before="user_id"), [])

    def test_invisible_marks_inside_a_number(self):
        for mark in "\u200b\u200c\u200d\u2060\ufeff\u202a\u202c\u2066\u2069":
            text = "ID 1012" + mark + "345672"
            [f] = scan(text)
            self.assertEqual((f.key, f.start, f.end), ("1012345672", 3, len(text)))

    def test_structured_are_high_confidence_and_sorted(self):
        found = scan("a@b.co and ID 1012345672")
        self.assertEqual([f.type for f in found], ["EMAIL", "SA_ID"])
        self.assertTrue(all(f.confidence == "high" for f in found))

    def test_bare_ids_are_low_confidence(self):
        # 1763000005 is a Unix timestamp that passes Luhn.
        for text in ("date -r 1763000005", "1012345672", "user_id=1012345672"):
            self.assertEqual([(f.type, f.confidence) for f in scan(text)], [("SA_ID", "low")], text)
        self.assertEqual(scan("date -r 1763000005", "high"), [])
        for text in ("رقم الهوية: 1012345672", "هويته ١٠١٢٣٤٥٦٧٢", "الإقامة 1012345672",
                     "Iqama no. 1012345672", '{"id": 1012345672}', "National ID 1012 345 672"):
            self.assertEqual([f.confidence for f in scan(text)], ["high"], text)


if __name__ == "__main__":
    unittest.main()
