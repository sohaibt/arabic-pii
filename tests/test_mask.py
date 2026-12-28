import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

from arabic_pii.mask import RULES_VERSION, load_vault, mask, open_vault, receipt, save_vault, unmask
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


    def test_similar_emails_do_not_share_a_placeholder(self):
        vault, text = {}, "ab@x.co then a-b@x.co"
        out, _ = mask(text, vault)
        self.assertEqual(out, "<EMAIL_1> then <EMAIL_2>")
        self.assertEqual(unmask(out, vault), text)

    def test_placeholder_already_in_text_is_not_reused(self):
        vault, text = {}, "template <PHONE_1>, real 0501234567, other 0559876543"
        out, _ = mask(text, vault)
        self.assertEqual(out, "template <PHONE_1>, real <PHONE_2>, other <PHONE_3>")
        self.assertEqual(unmask(out, vault), text)


class VaultFileTest(unittest.TestCase):
    def test_parallel_masks_never_swap_values(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "vault.json")
            texts = ["mobile 05012345%d" % i for i in range(10, 30)]
            procs = [
                subprocess.Popen(
                    [sys.executable, "-m", "arabic_pii", "mask", "--vault", path], cwd=root,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                for _ in texts
            ]
            for proc, text in zip(procs, texts):
                proc.stdin.write(text.encode())
                proc.stdin.close()
            masked = []
            for proc in procs:
                with proc.stdout, proc.stderr:
                    masked.append(proc.stdout.read().decode())
                    err = proc.stderr.read().decode()
                self.assertEqual(proc.wait(), 0, err)
            vault = load_vault(path)
            self.assertEqual([unmask(m, vault) for m in masked], texts)
            self.assertEqual(sorted(os.listdir(d)), ["vault.json", "vault.json.lock"])

    def test_error_inside_open_vault_saves_nothing_and_unlocks(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "vault.json")
            with self.assertRaises(RuntimeError):
                with open_vault(path) as vault:
                    mask("0501234567", vault)
                    raise RuntimeError
            with open_vault(path) as vault:
                self.assertEqual(vault, {})

    def test_save_is_private_and_loads(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "vault.json")
            self.assertEqual(load_vault(path), {})
            vault = {}
            mask("1012345672", vault)
            save_vault(path, vault)
            if os.name == "posix":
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
