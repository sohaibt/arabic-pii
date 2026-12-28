"""Claude Code hook: UserPromptSubmit and PreToolUse, block or mask."""
import collections
import copy
import datetime
import json
import os

from .detect import scan
from .mask import mask, open_vault, receipt

HOME = os.path.join(os.path.expanduser("~"), ".arabic-pii")
VAULT = os.path.join(HOME, "vault.json")
RECEIPTS = os.path.join(HOME, "receipts.jsonl")


def _strings(value, path=()):
    """Yield (path, text) for every string and whole number in a JSON value."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, int) and not isinstance(value, bool):
        yield path, str(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, path + (i,))


def _name(path):
    """The nearest JSON key, a cue for its value: {"national_id": "..."}."""
    return next((str(k) for k in reversed(path) if isinstance(k, str)), "")


def _set(obj, path, text):
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = text


def _log(path, event, tool, action, hits):
    rec = {
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        "tool": tool,
        "action": action,
        "findings": [
            dict(field=".".join(map(str, p)), **item) for p, found in hits for item in receipt(found)
        ],
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")


def handle(data, mode="block", vault_path=VAULT, receipt_path=RECEIPTS, min_confidence="low"):
    """Return the hook's JSON output as a dict, or None to let it through."""
    event = data.get("hook_event_name")
    if event == "UserPromptSubmit":
        fields = [(("prompt",), data.get("prompt") or "")]
    elif event == "PreToolUse":
        fields = list(_strings(data.get("tool_input") or {}))
    else:
        return None
    hits = [(p, found) for p, text in fields for found in [scan(text, min_confidence, _name(p))] if found]
    if not hits:
        return None
    _log(receipt_path, event, data.get("tool_name"), mode, hits)
    counts = collections.Counter(f.type for _, found in hits for f in found)
    summary = ", ".join("%s x%d" % kv for kv in counts.items())

    if mode == "block":
        reason = "arabic-pii blocked this: it contains personal data (%s). Remove it or mask it first." % summary
        if event == "UserPromptSubmit":
            return {"decision": "block", "reason": reason}
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }}

    with open_vault(vault_path) as vault:
        masked = {p: mask(text, vault, min_confidence, _name(p))[0] for p, text in fields}
    if event == "UserPromptSubmit":
        # Claude Code cannot rewrite a prompt, so hold it back and show the
        # masked version (the reason is shown to the user, not the model).
        return {"decision": "block", "reason": (
            "arabic-pii held this prompt back (%s). Send this masked version instead:\n\n%s"
            % (summary, masked[("prompt",)])
        )}
    new_input = copy.deepcopy(data["tool_input"])
    for p, _ in hits:
        _set(new_input, p, masked[p])
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": "arabic-pii masked personal data in the tool input (%s). Review before approving." % summary,
        "updatedInput": new_input,
    }}
