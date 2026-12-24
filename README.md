# arabic-pii

[![PyPI](https://img.shields.io/pypi/v/arabic-pii)](https://pypi.org/project/arabic-pii/)

Find and mask Arabic and GCC personal data before it reaches a model provider.

arabic-pii is a small Python library, CLI and Claude Code hook. It runs on your machine and uses only the standard library. It finds:

| Type | What | Check |
|---|---|---|
| `SA_ID` | Saudi national ID (10 digits, starts with 1) | Luhn; `high` after a cue word (هوية، ID …), else `low` |
| `SA_IQAMA` | Saudi Iqama (10 digits, starts with 2) | Luhn; `high` after a cue word (إقامة، iqama …), else `low` |
| `AE_ID` | Emirates ID (`784-YYYY-NNNNNNN-C`) | Luhn + year |
| `IBAN` | SA, AE, KW, QA, BH, OM IBANs | length + mod-97 |
| `PHONE` | GCC mobiles: +966, +971, +965, +974, +973, +968, and local `05…` | prefix + length |
| `EMAIL` | email addresses | pattern |
| `AR_NAME` | Arabic names after cue words (السيد، الأستاذة، اسمي، المريض، العميل …) or from a bundled name list | `high` / `low` confidence |

Arabic-Indic (٠١٢) and Persian (۰۱۲) digits work, and so do digits split by spaces or dashes. Offsets always point into your original text.

## Install

```
pip install arabic-pii
```

Python 3.10 or newer. No other dependencies, and no model download.

## Usage

### Scan

```
$ echo "رقم الهوية ١٠١٢٣٤٥٦٧٢" | arabic-pii scan
```

`scan` takes files, directories or stdin. A directory is walked recursively in sorted order, skipping VCS, cache and build folders plus binary or non-UTF-8 files. For each finding it prints JSON with the source, type, start and end offsets, confidence, rule version and a SHA-256 of the value. It never prints the value itself. It exits with 1 if it found anything, so you can use it in CI or a pre-commit check. Add `--min-confidence high` to skip list-only name matches and Saudi ID or Iqama numbers with no cue word before them. One in ten Unix timestamps passes the Luhn check, so a bare 10-digit number is only `low`. `arabic-pii --version` prints the installed version.

### Mask and unmask

```
$ echo "العميل محمد بن سعد، جوال 0501234567" | arabic-pii mask
العميل <AR_NAME_1>، جوال <PHONE_1>

$ echo "اتصل بـ <AR_NAME_1> على <PHONE_1>" | arabic-pii unmask
اتصل بـ محمد بن سعد على 0501234567
```

The same value always gets the same placeholder, even when it is written with different digits. The values are kept in a local vault file, `~/.arabic-pii/vault.json`, which only you can read (mode 0600). Use `--vault PATH` to choose another file. `mask` and `unmask` accept `-o` / `--output PATH` to write UTF-8 to a file, including the same path as the input.

### Claude Code hook

Add this to `.claude/settings.json` (one project) or `~/.claude/settings.json` (all projects):

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "arabic-pii hook --mode block" }] }
    ],
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "arabic-pii hook --mode mask --min-confidence high" }] }
    ]
  }
}
```

Tool inputs are full of numbers (timestamps, order IDs), so the PreToolUse hook uses `--min-confidence high`: it skips bare 10-digit numbers and list-only names. Drop the flag to catch those too, at the cost of more false alarms.

- `--mode block` stops a prompt or tool call that contains personal data and tells you which types it found.
- `--mode mask` on **PreToolUse** replaces the values in the tool input with placeholders and asks you to approve the changed call.
- `--mode mask` on **UserPromptSubmit** holds the prompt back and shows you a masked version to send instead. Claude Code does not let a hook rewrite a prompt. What the hook shows goes to you, not to the model.
- Every hit adds a line to `~/.arabic-pii/receipts.jsonl` (`--receipt PATH` to change) with the event, tool, action and the hash-only findings.
- If the hook cannot read its input, it exits with code 2, which blocks the call. It fails closed.
- The hook checks what goes **into** a prompt or tool call. It does not see tool **output**: if the agent reads a file or runs a command whose output holds personal data, that output reaches the model unchecked. Run `arabic-pii scan` on such files first.

### Python

```python
from arabic_pii import scan, mask, unmask

for f in scan("السيد خالد العتيبي، هوية 1012345672"):
    print(f.type, f.start, f.end, f.confidence)

vault = {}
masked, found = mask("IBAN SA0380000000608010167519", vault)
print(masked)                 # IBAN <IBAN_1>
print(unmask(masked, vault))  # IBAN SA0380000000608010167519
```

## How it is different

- **GCC coverage built in.** Presidio and shim-cli have no Saudi or Emirati ID recognizers, and the Saudi-only packages do not cover the UAE or the other GCC IBANs.
- **Fewer false hits.** IDs and IBANs must pass their checksums. Random 10-digit order numbers, foreign phone numbers and codes like `INV-1012345672` are left alone.
- **Arabic-aware.** It handles Arabic-Indic and Persian digits, mixed Arabic and Latin lines, and Arabic names found from cue words.
- **Made for agents.** It ships a ready Claude Code hook, reversible placeholders and a hash-only receipt.
- **Small and auditable.** About 500 lines of standard-library Python. It is fast enough to run before every prompt.

## Limits

- Names are found with cue words and a short name list, not a model. A name with no cue and no second name part is missed (`محمد` on its own is not flagged, on purpose).
- Local phone forms are covered only for `05…` numbers (Saudi Arabia and the UAE). The other GCC numbers need their country code (`+965`, `00974`, …). Landlines are not covered.
- The receipt hash is a plain SHA-256. A 10-digit ID can be brute-forced from its hash, so keep receipts private.

## Development

```
python3 -m unittest discover -s tests
python3 tests/make_corpus.py   # rebuilds tests/fixtures/corpus.jsonl (synthetic data)
```

## License

MIT
