import hashlib
import json
import os
import stat
import tempfile
import unittest

from arabic_pii.mask import RULES_VERSION, load_vault, mask, receipt, save_vault, unmask
from arabic_pii.detect import scan


class MaskTest(unittest.TestCase):
    def test_stable_placeholders(self):
        vault = {}
        out, found = mask("ID 1012345672, again ١٠١٢٣٤٥٦٧٢, other 2012345670", vault)
        self.assertEqual(out, "ID <SA_ID_1>, again <SA_ID_1>, other <SA_IQAMA_1>")
        self.assertEqual(len(found), 3)
        self.assertEqual(vault["SA_ID_1"]["value"], "1012345672")

    def test_numbering_continues_with_vault(self):
        vault = {}
        mask("0501234567", vault)
        out, _ = mask("0559876543 and 0501234567", vault)
        self.assertEqual(out, "<PHONE_2> and <PHONE_1>")

    def test_unmask_round_trip(self):
        vault = {}
        text = "السيد خالد العتيبي، جوال +966 50 123 4567، sara@example.com"
        out, _ = mask(text, vault)
        self.assertNotIn("خالد", out)
        self.assertEqual(unmask(out, vault), text)

    def test_unknown_placeholder_kept(self):
        self.assertEqual(unmask("hi <SA_ID_9>", {}), "hi <SA_ID_9>")

    def test_min_confidence(self):
        out, _ = mask("وصل فهد الدوسري", {}, min_confidence="high")
        self.assertEqual(out, "وصل فهد الدوسري")


class VaultFileTest(unittest.TestCase):
    def test_save_is_private_and_loads(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "vault.json")
            self.assertEqual(load_vault(path), {})
            vault = {}
            mask("1012345672", vault)
            save_vault(path, vault)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(load_vault(path), vault)


class ReceiptTest(unittest.TestCase):
    def test_hash_only(self):
        found = scan("ID ١٠١٢٣٤٥٦٧٢ mail a@b.co")
        items = receipt(found)
        dumped = json.dumps(items, ensure_ascii=False)
        self.assertNotIn("١٠١٢٣٤٥٦٧٢", dumped)
        self.assertNotIn("1012345672", dumped)
        self.assertNotIn("a@b.co", dumped)
        self.assertEqual(
            items[0],
            {
                "type": "SA_ID",
                "start": 3,
                "end": 13,
                "confidence": "high",
                "rule_version": RULES_VERSION,
                "sha256": hashlib.sha256(b"1012345672").hexdigest(),
            },
        )


if __name__ == "__main__":
    unittest.main()
