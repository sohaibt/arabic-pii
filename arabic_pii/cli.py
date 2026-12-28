"""arabic-pii command line: scan, mask, unmask, hook."""
import argparse
import codecs
import json
import os
import sys

from . import hook
from .detect import scan
from .mask import RULES_VERSION, load_vault, mask, open_vault, receipt, unmask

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


# Files are read and written as bytes: text mode would turn CRLF into LF,
# which shifts every offset and changes the masked file.
def _read_bytes(path):
    if path in (None, "-"):
        return sys.stdin.buffer.read()
    with open(path, "rb") as fh:
        return fh.read()


def _read(path):
    """Text to mask. UTF-8 only: a wrong guess here would damage the output."""
    try:
        return _read_bytes(path).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("%s is not UTF-8, convert it first" % (path or "stdin"))


def _write(text, path):
    raw = text.encode("utf-8")
    if path:
        with open(path, "wb") as fh:
            fh.write(raw)
    else:
        sys.stdout.buffer.write(raw)


def _decode(raw):
    """Text to scan: UTF-16 with a BOM, UTF-8, else Windows-1256. None if binary."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1256", "replace")


def _iter_dir_files(root):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            yield os.path.join(dirpath, name)


def _scan_sources(paths):
    """Return ([(name, text)], [files in a folder that could not be read as text])."""
    sources, skipped = [], []
    for src in paths or ["-"]:
        if src != "-" and os.path.isdir(src):
            for path in _iter_dir_files(src):
                try:
                    text = _decode(_read_bytes(path))
                except OSError:
                    text = None
                if text is None:
                    skipped.append(path)
                else:
                    sources.append((path, text))
            continue
        name = "<stdin>" if src == "-" else src
        text = _decode(_read_bytes(src))
        if text is None:
            raise ValueError("%s is not a text file" % name)
        sources.append((name, text))
    return sources, skipped


def main(argv=None):
    try:
        return _main(argv)
    except (OSError, ValueError) as exc:  # 1 means "found something", so not 1
        print("arabic-pii: %s" % exc, file=sys.stderr)
        return 2


def _main(argv):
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
        sources, skipped = _scan_sources(a.files)
        for name, text in sources:
            out += [dict(source=name, **item) for item in receipt(scan(text, a.min_confidence))]
        print(json.dumps({"rule_version": RULES_VERSION, "findings": out, "skipped": skipped}, indent=1))
        if skipped:
            print("arabic-pii: %d file(s) not checked, see \"skipped\"" % len(skipped), file=sys.stderr)
        return 1 if out else 0

    if a.cmd == "mask":
        text = _read(a.file)
        with open_vault(a.vault) as vault:
            text, _ = mask(text, vault, a.min_confidence)
        _write(text, a.output)
        return 0

    if a.cmd == "unmask":
        _write(unmask(_read(a.file), load_vault(a.vault)), a.output)
        return 0

    try:
        data = json.loads(sys.stdin.buffer.read())
        out = hook.handle(data, a.mode, a.vault, a.receipt, a.min_confidence)
    except Exception as exc:  # fail closed: exit 2 blocks the prompt or tool call
        print("arabic-pii hook error: %s" % exc, file=sys.stderr)
        return 2
    if out:
        print(json.dumps(out))  # ASCII, so printing cannot fail and let the call through
    return 0
