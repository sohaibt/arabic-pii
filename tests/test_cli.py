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

    def test_version_matches_pyproject(self):
        version = None
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("version"):
                    version = line.split("=", 1)[1].strip().strip('"')
                    break
        for flag in ("-V", "--version"):
            r = run([flag])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(version, r.stdout)

    def test_scan_directory_is_recursive_sorted_and_skips_junk(self):
        root = os.path.join(self.tmp.name, "tree")
        os.makedirs(os.path.join(root, "b"))
        os.makedirs(os.path.join(root, "a"))
        os.makedirs(os.path.join(root, ".git"))
        os.makedirs(os.path.join(root, "node_modules"))
        os.makedirs(os.path.join(root, "__pycache__"))
        with open(os.path.join(root, "b", "z.txt"), "w", encoding="utf-8") as fh:
            fh.write("clean\n")
        with open(os.path.join(root, "a", "m.txt"), "w", encoding="utf-8") as fh:
            fh.write("هوية ١٠١٢٣٤٥٦٧٢\n")
        with open(os.path.join(root, ".git", "secret.txt"), "w", encoding="utf-8") as fh:
            fh.write("هوية ١٠١٢٣٤٥٦٧٢\n")
        with open(os.path.join(root, "node_modules", "pkg.txt"), "w", encoding="utf-8") as fh:
            fh.write("هوية ١٠١٢٣٤٥٦٧٢\n")
        with open(os.path.join(root, "__pycache__", "x.txt"), "w", encoding="utf-8") as fh:
            fh.write("هوية ١٠١٢٣٤٥٦٧٢\n")
        with open(os.path.join(root, "bin.dat"), "wb") as fh:
            fh.write(b"abc\x00def")
        with open(os.path.join(root, "latin1.txt"), "wb") as fh:
            fh.write(b"\xff\xfe not utf-8")
        r = run(["scan", root])
        self.assertEqual(r.returncode, 1, r.stderr)
        sources = [item["source"] for item in json.loads(r.stdout)["findings"]]
        self.assertEqual(sources, [os.path.join(root, "a", "m.txt")])

    def test_scan_missing_explicit_path_exits_nonzero(self):
        r = run(["scan", os.path.join(self.tmp.name, "missing.txt")])
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_mask_and_unmask_output_including_inplace(self):
        path = os.path.join(self.tmp.name, "note.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("العميل محمد بن سعد، جوال 0501234567\n")
        masked = os.path.join(self.tmp.name, "masked.txt")
        r = run(["mask", "--vault", self.vault, path, "-o", masked])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "")
        with open(masked, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "العميل <AR_NAME_1>، جوال <PHONE_1>\n")
        r2 = run(["unmask", "--vault", self.vault, masked, "--output", path])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "العميل محمد بن سعد، جوال 0501234567\n")
        r3 = run(["mask", "--vault", self.vault, path, "-o", path])
        self.assertEqual(r3.returncode, 0, r3.stderr)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "العميل <AR_NAME_1>، جوال <PHONE_1>\n")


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
