"""Telemetry evidence tests; synthetic records, no user session access."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
module_spec = importlib.util.spec_from_file_location(
    "measure_task_usage", Path(__file__).resolve().parents[1] / "tools/measure_task_usage.py")
usage = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(usage)


def event(kind, payload):
    return {"type": kind, "timestamp": "2026-09-28T12:00:00Z", "payload": payload}


def fixture():
    return [
        event("response_item", {"type": "custom_tool_call", "call_id": "selected", "input": "private command"}),
        event("token_usage_record", {"response_id": "before", "usage": {}}),
        event("response_item", {"type": "custom_tool_call_output", "call_id": "selected", "output": "private é output"}),
        event("event_msg", {"type": "token_count", "info": {"total_token_usage": {"total_tokens": 999999}}}),
        event("token_usage_record", {"response_id": "after", "usage": {
            "input_tokens": 100, "cached_input_tokens": 80, "cache_write_input_tokens": 0,
            "output_tokens": 10, "reasoning_output_tokens": 3, "total_tokens": 110}})]


class UsageTests(unittest.TestCase):
    def setUp(self):
        # Keep fixture output in the repository's declared validation directory.
        out = Path(__file__).resolve().parents[1] / "build/Tests/context-usage"
        out.mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="case-", dir=out))
        self.path = self.directory / "session.jsonl"
        self.spec = {"session": "session.jsonl", "call_id": "selected",
                     "task": "loader", "scope": "one read"}

    def run_records(self, records, extra=b""):
        self.path.write_bytes(b"".join((json.dumps(e, ensure_ascii=False) + "\n").encode("utf-8") for e in records) + extra)
        return usage.measure({"samples": [self.spec]}, self.directory)

    def test_actual_response_not_cumulative_or_preceding(self):
        result = self.run_records(fixture())
        sample = result["samples"][0]
        self.assertEqual(sample["following_response_id"], "after")
        self.assertEqual(sample["following_whole_response_usage"]["total_tokens"], 110)
        self.assertEqual(sample["following_whole_response_usage"]["input_minus_cached_tokens"], 20)
        self.assertEqual(sample["recorded_output_bytes"], len("private é output".encode("utf-8")))
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(str(self.directory), json.dumps(result))

    def test_partial_final_line_is_excluded_and_identified(self):
        baseline = self.run_records(fixture())
        partial = self.run_records(fixture(), b'{"type":')
        self.assertEqual(baseline["sessions"][0]["prefix_sha256"], partial["sessions"][0]["prefix_sha256"])
        self.assertEqual(partial["sessions"][0]["excluded_trailing_bytes"], 8)

    def test_complete_corruption_is_refused(self):
        with self.assertRaisesRegex(ValueError, "invalid complete"):
            self.run_records(fixture(), b'{broken}\n')

    def test_missing_or_duplicate_call_and_output(self):
        for index in (0, 2):
            with self.subTest(index=index, form="missing"):
                records = fixture(); del records[index]
                with self.assertRaises(ValueError): self.run_records(records)
            with self.subTest(index=index, form="duplicate"):
                records = fixture(); records.insert(index, records[index])
                with self.assertRaises(ValueError): self.run_records(records)

    def test_output_before_call_is_refused(self):
        records = fixture(); records[0], records[2] = records[2], records[0]
        with self.assertRaisesRegex(ValueError, "out of order"): self.run_records(records)

    def test_absent_following_usage_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no following"): self.run_records(fixture()[:-1])

    def test_compaction_and_turn_boundaries_are_refused(self):
        for boundary in (event("compacted", {}), event("turn_context", {}),
                         event("event_msg", {"type": "task_started"}),
                         event("event_msg", {"type": "task_complete"})):
            records = fixture(); records.insert(3, boundary)
            with self.subTest(boundary=boundary):
                with self.assertRaises(ValueError): self.run_records(records)

    def test_intervening_tools_are_disclosed(self):
        records = fixture()
        records.insert(3, event("response_item", {"type": "function_call", "call_id": "other"}))
        self.assertEqual(self.run_records(records)["samples"][0]["intervening_tool_records"], 1)

    def test_reused_response_identity_is_refused(self):
        records = fixture(); records.append(records[-1])
        with self.assertRaisesRegex(ValueError, "duplicated"): self.run_records(records)

    def test_unknown_usage_never_becomes_zero(self):
        for field in usage.USAGE_FIELDS:
            for bad in (None, -1, True, 1.5, "123"):
                records = fixture(); records[-1]["payload"]["usage"][field] = bad
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(ValueError): self.run_records(records)

    def test_inconsistent_usage_is_refused(self):
        for field, bad in (("cached_input_tokens", 101), ("reasoning_output_tokens", 11), ("total_tokens", 113)):
            records = fixture(); records[-1]["payload"]["usage"][field] = bad
            with self.subTest(field=field):
                with self.assertRaises(ValueError): self.run_records(records)

    def test_duplicate_sample_is_refused(self):
        self.run_records(fixture())
        with self.assertRaisesRegex(ValueError, "duplicate selected"):
            usage.measure({"samples": [self.spec, self.spec]}, self.directory)

    def test_object_output_has_explicit_encoding(self):
        records = fixture(); records[2]["payload"]["output"] = [{"text": "private text"}]
        result = self.run_records(records)
        self.assertIn("canonical compact JSON", result["samples"][0]["output_encoding"])
        self.assertNotIn("private text", json.dumps(result))

    def test_bounded_session_and_sample_count(self):
        old = usage.MAX_SESSION_BYTES
        try:
            usage.MAX_SESSION_BYTES = 100
            with self.assertRaisesRegex(ValueError, "snapshot bound"): self.run_records(fixture())
        finally: usage.MAX_SESSION_BYTES = old
        for count in (0, 65):
            with self.assertRaisesRegex(ValueError, "1..64"):
                usage.measure({"samples": [self.spec] * count}, self.directory)

    def test_empty_content_and_labels_do_not_pass(self):
        self.path.write_bytes(b"unfinished")
        with self.assertRaisesRegex(ValueError, "no complete"): usage.read_snapshot(self.path)
        for field in ("task", "scope"):
            self.spec[field] = ""
            with self.assertRaisesRegex(ValueError, "nonempty"): self.run_records(fixture())
            self.spec[field] = "restored"


if __name__ == "__main__":
    unittest.main(verbosity=2)
