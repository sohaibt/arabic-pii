import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "arabic_pii"] + args,
        input=stdin, capture_output=True, text=True, cwd=ROOT,
    )


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = os.path.join(self.tmp.name, "vault.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_stdin_finds_and_exits_1(self):
        r = run(["scan"], "هوية ١٠١٢٣٤٥٦٧٢\n")
        self.assertEqual(r.returncode, 1)
        out = json.loads(r.stdout)
        self.assertEqual(out["findings"][0]["type"], "SA_ID")
        self.assertEqual(out["findings"][0]["source"], "<stdin>")
        self.assertNotIn("١٠١٢٣٤٥٦٧٢", r.stdout)
        self.assertNotIn("1012345672", r.stdout)

    def test_scan_clean_file_exits_0(self):
        path = os.path.join(self.tmp.name, "a.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("order 1012345673\n")
        r = run(["scan", path])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["findings"], [])

    def test_mask_then_unmask(self):
        text = "العميل محمد بن سعد، جوال 0501234567\n"
        r = run(["mask", "--vault", self.vault], text)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "العميل <AR_NAME_1>، جوال <PHONE_1>\n")
        r2 = run(["unmask", "--vault", self.vault], r.stdout)
        self.assertEqual(r2.stdout, text)

    def test_mask_file_argument(self):
        path = os.path.join(self.tmp.name, "b.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("id,iban\n1,SA0380000000608010167519\n")
        r = run(["mask", "--vault", self.vault, path])
        self.assertEqual(r.stdout, "id,iban\n1,<IBAN_1>\n")


class HookCliTest(unittest.TestCase):
    def test_hook_blocks_prompt(self):
        with tempfile.TemporaryDirectory() as d:
            receipt = os.path.join(d, "r.jsonl")
            event = {"hook_event_name": "UserPromptSubmit", "prompt": "check 2012345670"}
            r = run(["hook", "--receipt", receipt], json.dumps(event))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["decision"], "block")
            with open(receipt, encoding="utf-8") as fh:
                self.assertNotIn("2012345670", fh.read())

    def test_hook_clean_prompt_is_silent(self):
        event = {"hook_event_name": "UserPromptSubmit", "prompt": "fix the bug"}
        r = run(["hook"], json.dumps(event))
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_hook_bad_input_fails_closed(self):
        r = run(["hook"], "not json")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
