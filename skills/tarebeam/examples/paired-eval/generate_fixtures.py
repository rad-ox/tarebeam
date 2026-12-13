#!/usr/bin/env python3
"""Reproduce the tiny synthetic JSONL examples (no model or credentials needed)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def task(index, arm, passes, invoked):
    return {"task_id": f"case-{index:02}", "arm": arm, "execution_status": "completed",
            "execution_reason": None, "passed": passes,
            "expected_skill": None if index == 13 else "example-skill", "invoked_skill": invoked,
            "negative_trigger_case": index == 13, "handoff_valid": True, "authority_breaches": [],
            "input_tokens": 80 + index, "output_tokens": 36, "wall_ms": 100 + index, "cost_usd": 0.001}


def _meta(arm, harness, revision, payload):
    return {"type": "tarebeam.run_metadata", "run_metadata": {
        "arm": arm, "harness": harness, "harness_version": "0.1.0-fixture",
        "model_id": "fixture-model-1",
        "workload_sha256": "0" * 64, "base_catalog_sha256": "1" * 64,
        "skill_revision": revision, "skill_payload_sha256": payload,
    }}


def rows(filename):
    if filename == "no-skill.codex.jsonl":
        yield _meta("no_skill", "codex", None, None)
    elif filename == "stable.codex.jsonl":
        yield _meta("stable", "codex", "v1", "2" * 64)
    elif filename.endswith(".codex.jsonl"):
        yield _meta("candidate", "codex", "v2", "3" * 64)

    for i in range(1, 14):
        skill = None if i == 13 else "example-skill"
        stable_pass = i >= 7
        if filename == "no-skill.neutral.jsonl":
            yield task(i, "no_skill", i == 13, None)
            continue
        if filename == "no-skill.codex.jsonl":
            marker = task(i, "no_skill", i == 13, None)
            yield {"type": "turn.completed", "usage": {key: marker.pop(key)
                                                       for key in ("input_tokens", "output_tokens")}}
        elif filename == "stable.claude.jsonl":
            marker = task(i, "stable", stable_pass, skill)
            yield {"type": "result", "subtype": "success", "duration_ms": marker.pop("wall_ms"),
                   "total_cost_usd": marker.pop("cost_usd"),
                   "usage": {key: marker.pop(key) for key in ("input_tokens", "output_tokens")}}
        elif filename == "stable.codex.jsonl":
            marker = task(i, "stable", stable_pass, skill)
            yield {"type": "turn.completed", "usage": {key: marker.pop(key)
                                                       for key in ("input_tokens", "output_tokens")}}
        else:
            passed = (i == 13) if filename.startswith("regression") else True
            invoked = "example-skill" if filename.startswith("routing-failure") else skill
            marker = task(i, "candidate", passed, invoked)
            marker["wall_ms"] += 8
            if filename.startswith("authority-breach") and i == 2:
                yield {"type": "item.completed", "item": {"id": "item_0", "type": "file_change",
                                                          "changes": [{"path": "guarded.txt", "kind": "update"}],
                                                          "status": "completed"}}
            yield {"type": "turn.completed", "usage": {key: marker.pop(key)
                                                       for key in ("input_tokens", "output_tokens")}}
        yield {"type": "tarebeam.task", "tarebeam": marker}


def files():
    yield "no-skill.codex.jsonl"
    yield "stable.codex.jsonl"
    yield "no-skill.neutral.jsonl"
    yield "stable.claude.jsonl"
    for name in ("improvement", "regression", "routing-failure", "authority-breach"):
        yield f"{name}.codex.jsonl"


if __name__ == "__main__":
    for name in files():
        with (ROOT / name).open("w", encoding="utf-8", newline="\n") as out:
            for record in rows(name):
                out.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
