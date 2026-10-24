"""Audit explicitly selected real tool reads and the following model response.

This reads local JSONL telemetry, never sends it anywhere, and emits no prompt,
command, result, reasoning, or environment text. A caller supplies exact call IDs;
the tool does not guess which task a command belongs to. Model usage is the whole
following response, including replayed context, not the selected file's tokens.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

MAX_SESSION_BYTES = 256 * 1024 * 1024
MAX_SAMPLES = 64
USAGE_FIELDS = ("input_tokens", "cached_input_tokens", "cache_write_input_tokens",
                "output_tokens", "reasoning_output_tokens", "total_tokens")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_snapshot(path: Path) -> tuple[dict, list[dict]]:
    """Freeze a bounded prefix; refuse corruption, permit one unfinished last line."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_SESSION_BYTES + 1)
    if len(raw) > MAX_SESSION_BYTES:
        raise ValueError("session exceeds the 256 MiB snapshot bound")
    end = raw.rfind(b"\n") + 1
    if not end:
        raise ValueError("session has no complete JSONL records")
    prefix = raw[:end]
    records = []
    for number, line in enumerate(prefix.splitlines(), 1):
        try:
            record = json.loads(line)
        except (ValueError, UnicodeError) as error:
            raise ValueError(f"invalid complete JSONL record {number}") from error
        if not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
            raise ValueError(f"invalid record envelope {number}")
        record["_line"] = number
        records.append(record)
    return ({"session_file": path.name, "prefix_bytes": end,
             "prefix_sha256": digest(prefix), "complete_records": len(records),
             "excluded_trailing_bytes": len(raw) - end}, records)


def response_usage(payload: dict) -> dict:
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        raise ValueError("per-response usage is unavailable")
    result = {}
    for field in USAGE_FIELDS:
        value = usage.get(field)
        if type(value) is not int or value < 0:
            raise ValueError(f"missing or invalid usage field: {field}")
        result[field] = value
    if result["cached_input_tokens"] > result["input_tokens"]:
        raise ValueError("cached input exceeds input tokens")
    if result["reasoning_output_tokens"] > result["output_tokens"]:
        raise ValueError("reasoning output exceeds output tokens")
    if result["total_tokens"] != result["input_tokens"] + result["output_tokens"]:
        raise ValueError("inconsistent per-response token total")
    result["input_minus_cached_tokens"] = result["input_tokens"] - result["cached_input_tokens"]
    return result


def select_sample(records: list[dict], spec: dict) -> dict:
    call_id = spec.get("call_id")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("each sample requires an exact call_id")
    matches = [(i, e) for i, e in enumerate(records)
               if e.get("type") == "response_item"
               and e["payload"].get("type") in ("function_call", "custom_tool_call")
               and e["payload"].get("call_id") == call_id]
    if len(matches) != 1:
        raise ValueError("selected tool call is missing or duplicated")
    call_index, call = matches[0]
    outputs = [(i, e) for i, e in enumerate(records)
               if e.get("type") == "response_item"
               and e["payload"].get("type") in ("function_call_output", "custom_tool_call_output")
               and e["payload"].get("call_id") == call_id]
    if len(outputs) != 1 or outputs[0][0] <= call_index:
        raise ValueError("selected tool output is missing, duplicated, or out of order")
    output_index, output = outputs[0]
    # Only explicit per-response records are evidence. Cumulative token_count
    # events may be duplicated/rebased and must never be differenced or summed.
    following = None
    intervening_calls = 0
    intervening_outputs = 0
    for event in records[output_index + 1:]:
        if event.get("type") == "compacted":
            raise ValueError("compaction separates the output from response usage")
        if event.get("type") == "turn_context" or (event.get("type") == "event_msg"
                and event["payload"].get("type") in ("task_complete", "task_started")):
            raise ValueError("turn boundary separates the output from response usage")
        if event.get("type") == "token_usage_record":
            following = event
            break
        if event.get("type") == "response_item":
            kind = event["payload"].get("type")
            if kind in ("function_call", "custom_tool_call"):
                intervening_calls += 1
            elif kind in ("function_call_output", "custom_tool_call_output"):
                intervening_outputs += 1
    if following is None:
        raise ValueError("no following per-response usage record")
    response_id = following["payload"].get("response_id")
    if not isinstance(response_id, str) or not response_id:
        raise ValueError("following usage has no response identity")
    same = [e for e in records if e.get("type") == "token_usage_record"
            and e["payload"].get("response_id") == response_id]
    if len(same) != 1:
        raise ValueError("following response identity is duplicated")
    content = output["payload"].get("output")
    if isinstance(content, str):
        encoded = content.encode("utf-8")
        encoding = "UTF-8 of recorded output string"
    elif isinstance(content, (list, dict)):
        encoded = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        encoding = "canonical compact JSON UTF-8 of recorded output object"
    else:
        raise ValueError("selected tool output has unsupported content")
    for label in ("task", "scope"):
        if not isinstance(spec.get(label), str) or not spec[label].strip():
            raise ValueError(f"each sample requires a nonempty {label}")
    return {"task": spec["task"], "scope": spec["scope"], "call_id": call_id,
            "call_line": call["_line"], "call_timestamp": call.get("timestamp"),
            "output_line": output["_line"], "output_timestamp": output.get("timestamp"),
            "recorded_output_bytes": len(encoded), "recorded_output_sha256": digest(encoded),
            "output_encoding": encoding,
            "following_response_id": response_id, "usage_line": following["_line"],
            "usage_timestamp": following.get("timestamp"),
            "intervening_tool_records": intervening_calls + intervening_outputs,
            "intervening_tool_calls": intervening_calls,
            "intervening_tool_outputs": intervening_outputs,
            "following_whole_response_usage": response_usage(following["payload"])}


def measure(plan: dict, base: Path) -> dict:
    specs = plan.get("samples")
    if not isinstance(specs, list) or not 1 <= len(specs) <= MAX_SAMPLES:
        raise ValueError("plan requires 1..64 explicitly selected samples")
    cache = {}
    samples = []
    seen = set()
    for spec in specs:
        if not isinstance(spec, dict) or not isinstance(spec.get("session"), str):
            raise ValueError("each sample requires a session path")
        path = (base / spec["session"]).resolve()
        key = (str(path), spec.get("call_id"))
        if key in seen:
            raise ValueError("duplicate selected call")
        seen.add(key)
        if path not in cache:
            cache[path] = read_snapshot(path)
        receipt, records = cache[path]
        sample = select_sample(records, spec)
        sample["session_prefix_sha256"] = receipt["prefix_sha256"]
        samples.append(sample)
    return {"schema": 1,
            "metric": "Observed local tool-output bytes and next whole-response token telemetry",
            "limitations": [
                "Input tokens include replayed system instructions and conversation, including cached input.",
                "Whole-response usage cannot attribute tokens to one file or tool result.",
                "Batched reads and intervening tools are retained and explicitly described by each sample.",
                "Reasoning tokens are a subset of output tokens, not an extra charge here.",
                "No counterfactual, tokenizer estimate, savings percentage, model price, or billing claim.",
                "Sessions may grow after the hashed prefix; prompts and output content are not exported."],
            "sessions": [receipt for receipt, _ in cache.values()], "samples": samples}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, help="JSON with explicit session/call_id/task/scope samples")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = measure(json.loads(args.plan.read_text(encoding="utf-8-sig")), args.plan.parent)
    # Prepare everything before touching a prior receipt. Create-only avoids
    # silently replacing the evidence against which someone reviewed a claim.
    encoded = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(encoded)
    print(f"Recorded {len(result['samples'])} real task observations; no token-saving inference.")


if __name__ == "__main__":
    main()
