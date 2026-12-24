"""arabic-pii command line: scan, mask, unmask, hook."""
import argparse
import json
import os
import sys

from . import hook
from .detect import scan
from .mask import RULES_VERSION, load_vault, mask, receipt, save_vault, unmask

SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
}


def _package_version():
    try:
        from importlib.metadata import version
        return version("arabic-pii")
    except Exception:
        from . import __version__
        return __version__


def _read(path):
    if path in (None, "-"):
        return sys.stdin.read()
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write(text, path):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


def _is_binary(path):
    with open(path, "rb") as fh:
        return b"\x00" in fh.read(8192)


def _iter_dir_files(root):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            yield os.path.join(dirpath, name)


def _scan_sources(paths):
    sources = []
    for src in paths or ["-"]:
        if src != "-" and os.path.isdir(src):
            for path in _iter_dir_files(src):
                try:
                    if _is_binary(path):
                        continue
                    text = _read(path)
                except (OSError, UnicodeDecodeError):
                    continue
                sources.append((path, text))
            continue
        name = "<stdin>" if src == "-" else src
        sources.append((name, _read(src)))
    return sources


def main(argv=None):
    p = argparse.ArgumentParser(prog="arabic-pii", description="Find and mask Arabic and GCC personal data.")
    p.add_argument("-V", "--version", action="version", version="%(prog)s " + _package_version())
    sub = p.add_subparsers(dest="cmd", required=True)
    conf = dict(choices=["low", "high"], default="low", help="skip low-confidence names with 'high'")

    s = sub.add_parser("scan", help="report findings as hash-only JSON; exit 1 if any")
    s.add_argument("files", nargs="*")
    s.add_argument("--min-confidence", **conf)

    m = sub.add_parser("mask", help="replace findings with <TYPE_N> placeholders")
    m.add_argument("file", nargs="?")
    m.add_argument("--vault", default=hook.VAULT)
    m.add_argument("-o", "--output", help="write UTF-8 output to this file instead of stdout")
    m.add_argument("--min-confidence", **conf)

    u = sub.add_parser("unmask", help="restore placeholders from the vault")
    u.add_argument("file", nargs="?")
    u.add_argument("--vault", default=hook.VAULT)
    u.add_argument("-o", "--output", help="write UTF-8 output to this file instead of stdout")

    h = sub.add_parser("hook", help="Claude Code hook: reads the event JSON on stdin")
    h.add_argument("--mode", choices=["block", "mask"], default="block")
    h.add_argument("--vault", default=hook.VAULT)
    h.add_argument("--receipt", default=hook.RECEIPTS)
    h.add_argument("--min-confidence", **conf)

    a = p.parse_args(argv)

    if a.cmd == "scan":
        out = []
        try:
            sources = _scan_sources(a.files)
        except OSError as exc:
            print("arabic-pii: %s" % exc, file=sys.stderr)
            return 2
        for name, text in sources:
            out += [dict(source=name, **item) for item in receipt(scan(text, a.min_confidence))]
        print(json.dumps({"rule_version": RULES_VERSION, "findings": out}, indent=1))
        return 1 if out else 0

    if a.cmd == "mask":
        vault = load_vault(a.vault)
        text, _ = mask(_read(a.file), vault, a.min_confidence)
        save_vault(a.vault, vault)
        _write(text, a.output)
        return 0

    if a.cmd == "unmask":
        _write(unmask(_read(a.file), load_vault(a.vault)), a.output)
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
