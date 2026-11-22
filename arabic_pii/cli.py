"""arabic-pii command line: scan, mask, unmask, hook."""
import argparse
import json
import sys

from . import hook
from .detect import scan
from .mask import RULES_VERSION, load_vault, mask, receipt, save_vault, unmask


def _read(path):
    if path in (None, "-"):
        return sys.stdin.read()
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main(argv=None):
    p = argparse.ArgumentParser(prog="arabic-pii", description="Find and mask Arabic and GCC personal data.")
    sub = p.add_subparsers(dest="cmd", required=True)
    conf = dict(choices=["low", "high"], default="low", help="skip low-confidence names with 'high'")

    s = sub.add_parser("scan", help="report findings as hash-only JSON; exit 1 if any")
    s.add_argument("files", nargs="*")
    s.add_argument("--min-confidence", **conf)

    m = sub.add_parser("mask", help="replace findings with <TYPE_N> placeholders")
    m.add_argument("file", nargs="?")
    m.add_argument("--vault", default=hook.VAULT)
    m.add_argument("--min-confidence", **conf)

    u = sub.add_parser("unmask", help="restore placeholders from the vault")
    u.add_argument("file", nargs="?")
    u.add_argument("--vault", default=hook.VAULT)

    h = sub.add_parser("hook", help="Claude Code hook: reads the event JSON on stdin")
    h.add_argument("--mode", choices=["block", "mask"], default="block")
    h.add_argument("--vault", default=hook.VAULT)
    h.add_argument("--receipt", default=hook.RECEIPTS)
    h.add_argument("--min-confidence", **conf)

    a = p.parse_args(argv)

    if a.cmd == "scan":
        out = []
        for src in a.files or ["-"]:
            name = "<stdin>" if src == "-" else src
            out += [dict(source=name, **item) for item in receipt(scan(_read(src), a.min_confidence))]
        print(json.dumps({"rule_version": RULES_VERSION, "findings": out}, indent=1))
        return 1 if out else 0

    if a.cmd == "mask":
        vault = load_vault(a.vault)
        text, _ = mask(_read(a.file), vault, a.min_confidence)
        save_vault(a.vault, vault)
        sys.stdout.write(text)
        return 0

    if a.cmd == "unmask":
        sys.stdout.write(unmask(_read(a.file), load_vault(a.vault)))
        return 0

    try:
        data = json.loads(sys.stdin.read())
        out = hook.handle(data, a.mode, a.vault, a.receipt, a.min_confidence)
    except Exception as exc:  # fail closed: exit 2 blocks the prompt or tool call
        print("arabic-pii hook error: %s" % exc, file=sys.stderr)
        return 2
    if out:
        print(json.dumps(out, ensure_ascii=False))
    return 0
