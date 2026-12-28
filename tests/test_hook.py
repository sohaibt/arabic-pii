import json
import os
import tempfile
import unittest

from arabic_pii.hook import handle
from arabic_pii.mask import load_vault


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = dict(
            vault_path=os.path.join(self.tmp.name, "vault.json"),
            receipt_path=os.path.join(self.tmp.name, "receipts.jsonl"),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def receipts(self):
        with open(self.paths["receipt_path"], encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def test_prompt_block(self):
        out = handle({"hook_event_name": "UserPromptSubmit", "prompt": "IBAN SA0380000000608010167519"}, **self.paths)
        self.assertEqual(out["decision"], "block")
        self.assertIn("IBAN x1", out["reason"])
        self.assertNotIn("SA0380000000608010167519", out["reason"])
        [rec] = self.receipts()
        self.assertEqual(rec["action"], "block")
        self.assertEqual(rec["findings"][0]["type"], "IBAN")
        self.assertEqual(rec["findings"][0]["field"], "prompt")

    def test_prompt_mask_shows_masked_text(self):
        out = handle(
            {"hook_event_name": "UserPromptSubmit", "prompt": "اسمي سارة وجوالي 0501234567"},
            mode="mask", **self.paths,
        )
        self.assertEqual(out["decision"], "block")
        self.assertIn("اسمي <AR_NAME_1> وجوالي <PHONE_1>", out["reason"])
        self.assertEqual(load_vault(self.paths["vault_path"])["PHONE_1"]["value"], "0501234567")

    def test_tool_block(self):
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "a.txt", "content": "EID 784-1990-1234567-6"},
        }
        out = handle(event, **self.paths)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("AE_ID x1", out["permissionDecisionReason"])
        self.assertEqual(self.receipts()[0]["tool"], "Write")

    def test_tool_mask_updates_nested_input(self):
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": "x", "edits": [{"new_string": "mail a@b.co", "n": 1}]},
        }
        out = handle(event, mode="mask", **self.paths)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "ask")
        self.assertEqual(
            out["updatedInput"],
            {"file_path": "x", "edits": [{"new_string": "mail <EMAIL_1>", "n": 1}]},
        )
        self.assertEqual(self.receipts()[0]["findings"][0]["field"], "edits.0.new_string")

    def tool(self, tool_input, **kw):
        event = {"hook_event_name": "PreToolUse", "tool_name": "mcp__x__y", "tool_input": tool_input}
        out = handle(event, mode="mask", min_confidence="high", **self.paths, **kw)
        return out and out["hookSpecificOutput"]["updatedInput"]

    def test_json_key_is_a_cue(self):
        self.assertEqual(self.tool({"national_id": "1012345672"}), {"national_id": "<SA_ID_1>"})
        self.assertEqual(self.tool({"iqamas": 1, "iqama": ["2012345670"]}), {"iqamas": 1, "iqama": ["<SA_IQAMA_1>"]})
        self.assertIsNone(self.tool({"user_id": "1012345672"}))

    def test_json_numbers_are_checked(self):
        self.assertEqual(
            self.tool({"id": 1012345672, "phone": 966501234567, "n": 3, "ok": True, "x": None}),
            {"id": "<SA_ID_1>", "phone": "<PHONE_1>", "n": 3, "ok": True, "x": None},
        )
        self.assertIsNone(self.tool({"timestamp": 1763000005}))

    def test_bare_arabic_digits_in_a_command(self):
        self.assertEqual(self.tool({"command": "echo ١٠١٢٣٤٥٦٧٢"}), {"command": "echo <SA_ID_1>"})

    def test_clean_and_other_events(self):
        self.assertIsNone(handle({"hook_event_name": "UserPromptSubmit", "prompt": "hello"}, **self.paths))
        self.assertIsNone(handle({"hook_event_name": "Stop"}, **self.paths))
        self.assertFalse(os.path.exists(self.paths["receipt_path"]))


if __name__ == "__main__":
    unittest.main()
