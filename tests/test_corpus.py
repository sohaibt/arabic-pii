"""Synthetic bilingual corpus: recall on IDs, no hits on look-alikes.

The corpus is made by tests/make_corpus.py (fixed seed, its own checksum
code). Every value in it is synthetic.
"""
import json
import os
import unittest

from arabic_pii.detect import scan

CORPUS = os.path.join(os.path.dirname(__file__), "fixtures", "corpus.jsonl")


def load():
    with open(CORPUS, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load()
        cls.pos = [r for r in cls.rows if r["expect"]]
        cls.neg = [r for r in cls.rows if not r["expect"]]

    def test_size(self):
        self.assertGreaterEqual(len(self.rows), 150)
        self.assertGreaterEqual(len(self.pos), 75)
        self.assertGreaterEqual(len(self.neg), 50)
        self.assertEqual(len({r["id"] for r in self.rows}), len(self.rows))
        self.assertTrue(any(r["lang"] == "ar" for r in self.rows))
        self.assertTrue(any(r["lang"] == "en" for r in self.rows))

    def test_structured_recall_is_total(self):
        missed, total = [], 0
        for r in self.pos:
            got = {(f.type, f.text) for f in scan(r["text"])}
            for typ, value, _ in r["expect"]:
                if typ != "AR_NAME":
                    total += 1
                    if (typ, value) not in got:
                        missed.append((r["id"], typ, value))
        self.assertGreaterEqual(total, 100)
        self.assertEqual(missed, [])

    def test_no_hits_on_lookalikes(self):
        hits = [(r["id"], [(f.type, f.text) for f in scan(r["text"])]) for r in self.neg]
        self.assertEqual([h for h in hits if h[1]], [])

    def test_exact_findings(self):
        bad = []
        for r in self.pos:
            got = sorted((f.type, f.text, f.confidence) for f in scan(r["text"]))
            want = sorted(tuple(e) for e in r["expect"])
            if got != want:
                bad.append((r["id"], got, want))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
