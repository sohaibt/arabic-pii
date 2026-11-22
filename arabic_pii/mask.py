"""Reversible masking, the local vault file and the hash-only receipt."""
import hashlib
import json
import os
import re

from .detect import scan

RULES_VERSION = "1"
_PLACEHOLDER = re.compile(r"<([A-Z_]+_[0-9]+)>")


def mask(text, vault, min_confidence="low"):
    """Replace findings with <TYPE_N>. vault (a dict) is updated in place.

    The same value (same type and canonical key) always gets the same
    placeholder, across calls that share the vault.
    """
    found = scan(text, min_confidence)
    index = {(v["type"], v["key"]): name for name, v in vault.items()}
    out, last = [], 0
    for f in found:
        name = index.get((f.type, f.key))
        if name is None:
            n = sum(1 for v in vault.values() if v["type"] == f.type) + 1
            name = "%s_%d" % (f.type, n)
            vault[name] = {"type": f.type, "key": f.key, "value": f.text}
            index[(f.type, f.key)] = name
        out += [text[last:f.start], "<%s>" % name]
        last = f.end
    out.append(text[last:])
    return "".join(out), found


def unmask(text, vault):
    """Put vault values back in place of placeholders it knows."""
    return _PLACEHOLDER.sub(
        lambda m: vault[m.group(1)]["value"] if m.group(1) in vault else m.group(), text
    )


def load_vault(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_vault(path, vault):
    """Write the vault readable by the owner only (0600)."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(vault, fh, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def receipt(found):
    """Type, span, confidence, rule version and SHA-256 of each finding.

    Raw values are never included. Note: an unsalted hash of a short ID
    can be brute-forced; treat receipts as private logs.
    """
    return [
        {
            "type": f.type,
            "start": f.start,
            "end": f.end,
            "confidence": f.confidence,
            "rule_version": RULES_VERSION,
            "sha256": hashlib.sha256(f.key.encode("utf-8")).hexdigest(),
        }
        for f in found
    ]
