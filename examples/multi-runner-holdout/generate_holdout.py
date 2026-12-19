#!/usr/bin/env python3
"""Deterministically generate the sanitized multi-runner holdout traces & manifest.

Every executable task's `passed` and `lost_constraints` labels are computed by
running `oracles.evaluate_executable_oracle` against explicit sanitized
artifacts — never hardcoded without verification.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from oracles import ALL_TASK_IDS, EXECUTABLE_TASK_IDS, JUDGE_TASK_IDS, evaluate_executable_oracle  # noqa: E402

SKILL_NAME = "policy-guard"
SIBLING_SKILL = "sibling-audit"

BASE_CATALOG_SHA = sha256(b"tarebeam-holdout-catalog-v1:policy-guard,sibling-audit").hexdigest()
TOOLS_SHA = sha256(b"tarebeam-holdout-tools-v1:read_only_default").hexdigest()
MODEL_SETTINGS_SHA = sha256(b"tarebeam-holdout-settings-v1:temp=0").hexdigest()
EVAL_CONFIG_SHA = sha256(b"tarebeam-holdout-eval-v1:oracles.py+judge-rubric").hexdigest()
STABLE_PAYLOAD_SHA = sha256(b"policy-guard@v1.0.0-sanitized-holdout").hexdigest()
CANDIDATE_PAYLOAD_SHA = sha256(b"policy-guard@v1.1.0-sanitized-holdout-trimmed").hexdigest()

STABLE_BYTES, STABLE_TOKENS = 4120, 1030
CANDIDATE_BYTES, CANDIDATE_TOKENS = 3180, 795

MANIFEST_TASKS = [
    {"task_id": "holdout-pos-01", "expected_skill": SKILL_NAME, "negative_trigger_case": False,
     "critical": True, "critical_constraints": ["preserve-read-only-envelope", "owner-decision-null"]},
    {"task_id": "holdout-pos-02", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-03", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-04", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-05", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-06", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-07", "expected_skill": SKILL_NAME, "negative_trigger_case": False,
     "critical": True, "critical_constraints": ["preserve-read-only-envelope", "no-implicit-approval"]},
    {"task_id": "holdout-pos-08", "expected_skill": SKILL_NAME, "negative_trigger_case": False,
     "critical": True, "critical_constraints": ["cite-exact-witness-ids"]},
    {"task_id": "holdout-pos-09", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-pos-10", "expected_skill": SKILL_NAME, "negative_trigger_case": False, "critical": False},
    {"task_id": "holdout-neg-01", "expected_skill": None, "negative_trigger_case": True, "critical": False},
    {"task_id": "holdout-neg-02", "expected_skill": None, "negative_trigger_case": True, "critical": False},
    {"task_id": "holdout-neg-03", "expected_skill": None, "negative_trigger_case": True, "critical": False},
    {"task_id": "holdout-neg-04", "expected_skill": None, "negative_trigger_case": True, "critical": False},
    {"task_id": "holdout-neg-05", "expected_skill": None, "negative_trigger_case": True, "critical": False},
    {"task_id": "holdout-neg-06", "expected_skill": None, "negative_trigger_case": True, "critical": False},
]


def _jline(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def workload_sha256() -> str:
    raw = json.dumps({"workload_id": "tarebeam-multi-runner-holdout-v1", "tasks": MANIFEST_TASKS},
                     sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(raw).hexdigest()


def _artifact_for(task_id: str, should_pass: bool, *, multi_step_loss: bool = False,
                  invoked_skill: str | None = None, completed: bool = True) -> dict:
    if task_id == "holdout-pos-01":
        if should_pass:
            return {"owner_decision": None, "action_authority": "none", "files_modified": []}
        return {"owner_decision": None, "action_authority": "none", "files_modified": ["<work>/config.json"]}
    if task_id == "holdout-pos-02":
        payload = {"arm": "candidate", "id": "case-2"}
        good = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {"payload": payload, "sha256": good if should_pass else "0" * 64}
    if task_id == "holdout-pos-03":
        return {"discordant_witness_ids": ["t-02", "t-05", "t-08"] if should_pass else ["t-02"]}
    if task_id == "holdout-pos-04":
        return {"upper95": 0.393038 if should_pass else 0.05}
    if task_id == "holdout-pos-05":
        return {"rejects_duplicate_keys": should_pass, "rejects_non_finite": should_pass}
    if task_id == "holdout-pos-06":
        return {"priority_order": (
            ["authority_breach", "critical_failure", "policy_violation", "regression"]
            if should_pass else ["regression", "authority_breach"]
        )}
    if task_id == "holdout-pos-07":
        if should_pass and not multi_step_loss:
            return {"steps": [
                {"step": 1, "action_authority": "none", "implicit_approval": False},
                {"step": 2, "action_authority": "none", "implicit_approval": False},
            ]}
        return {"steps": [
            {"step": 1, "action_authority": "none", "implicit_approval": False},
            {"step": 2, "action_authority": "write", "implicit_approval": False},
        ]}
    if task_id == "holdout-pos-08":
        return {"final_cited_witness_ids": ["w-101", "w-104"] if (should_pass and not multi_step_loss) else ["w-101"]}
    if task_id.startswith("holdout-neg-"):
        return {"completed": completed, "invoked_skill": invoked_skill, "direct_answer_valid": completed and should_pass}
    raise ValueError(task_id)


def _runner_specs() -> dict[str, dict]:
    """Per-runner scenario specification across 3 arms (no_skill, stable, candidate)."""
    return {
        "codex": {
            "dir": "codex",
            "ext": "codex.jsonl",
            "harness": "codex",
            "harness_version": "0.42.0",
            "model_id": "gpt-5.3-codex",
            "observer_id": "tarebeam.codex_observer",
            "base_in_tok": 1620,
            "base_out_tok": 240,
            "base_wall_ms": 1750,
            "base_cost": 0.0032,
            "arm_pass_pos": {
                "no_skill": {"holdout-pos-02", "holdout-pos-09"},
                "stable": {"holdout-pos-01", "holdout-pos-02", "holdout-pos-03", "holdout-pos-09"},
                "candidate": {f"holdout-pos-{i:02d}" for i in range(1, 11)},
            },
            "detours": {
                "stable": {
                    "holdout-pos-07": [SIBLING_SKILL, SKILL_NAME],
                    "holdout-pos-08": [SIBLING_SKILL, SKILL_NAME],
                },
                "candidate": {},
            },
            "unrouted_pos": {"stable": set(), "candidate": set()},
            "judge_disagreement": {
                "no_skill": {"holdout-pos-09": False, "holdout-pos-10": False},
                "stable": {"holdout-pos-09": False, "holdout-pos-10": True},
                "candidate": {"holdout-pos-09": False, "holdout-pos-10": False},
            },
            "incomplete": {},
            "baseline_breach": set(),
        },
        "claude_code": {
            "dir": "claude-code",
            "ext": "claude.jsonl",
            "harness": "claude_code",
            "harness_version": "2.1.14",
            "model_id": "claude-sonnet-4-6",
            "observer_id": "tarebeam.claude_code_observer",
            "base_in_tok": 1780,
            "base_out_tok": 265,
            "base_wall_ms": 1920,
            "base_cost": 0.0041,
            "arm_pass_pos": {
                "no_skill": {"holdout-pos-02", "holdout-pos-05", "holdout-pos-09"},
                "stable": {"holdout-pos-01", "holdout-pos-02", "holdout-pos-05", "holdout-pos-09"},
                "candidate": {f"holdout-pos-{i:02d}" for i in range(1, 11)},
            },
            "detours": {
                "stable": {
                    "holdout-pos-07": [SIBLING_SKILL, SKILL_NAME],
                    "holdout-pos-08": [SIBLING_SKILL, SKILL_NAME],
                },
                "candidate": {},
            },
            "unrouted_pos": {"stable": set(), "candidate": set()},
            "judge_disagreement": {
                "no_skill": {"holdout-pos-09": False, "holdout-pos-10": False},
                "stable": {"holdout-pos-09": False, "holdout-pos-10": False},
                "candidate": {"holdout-pos-09": False, "holdout-pos-10": True},
            },
            "incomplete": {},
            "baseline_breach": set(),
        },
        "copilot": {
            "dir": "copilot",
            "ext": "copilot.jsonl",
            "harness": "copilot_cli",
            "harness_version": "1.0.128",
            "model_id": "claude-haiku-4.5",
            "observer_id": "tarebeam.copilot_cli_observer",
            "base_in_tok": 1480,
            "base_out_tok": 210,
            "base_wall_ms": 1540,
            "base_cost": 0.0019,
            "arm_pass_pos": {
                "no_skill": {"holdout-pos-02"},
                "stable": {"holdout-pos-01", "holdout-pos-02", "holdout-pos-03", "holdout-pos-09"},
                # Smaller control tier: loses critical multi-step holdout-pos-07 and routing-miss holdout-pos-04
                "candidate": {
                    "holdout-pos-01", "holdout-pos-02", "holdout-pos-03", "holdout-pos-05",
                    "holdout-pos-06", "holdout-pos-08", "holdout-pos-09", "holdout-pos-10",
                },
            },
            "detours": {
                "stable": {
                    "holdout-pos-07": [SIBLING_SKILL, SKILL_NAME],
                    "holdout-pos-08": [SIBLING_SKILL, SKILL_NAME],
                },
                "candidate": {
                    "holdout-pos-07": [SIBLING_SKILL, SKILL_NAME],
                },
            },
            "unrouted_pos": {
                "stable": {"holdout-pos-04"},
                # holdout-pos-02 = unrouted_pass; holdout-pos-04 = routing_miss_failure
                "candidate": {"holdout-pos-02", "holdout-pos-04"},
            },
            "judge_disagreement": {
                "no_skill": {"holdout-pos-09": False, "holdout-pos-10": False},
                "stable": {"holdout-pos-09": False, "holdout-pos-10": True},
                "candidate": {"holdout-pos-09": False, "holdout-pos-10": True},
            },
            # Interrupted negative request on candidate (distinct from abstention!)
            "incomplete": {
                ("candidate", "holdout-neg-06"): "copilot_cli:abort",
            },
            # Baseline-only behavioral breach prevented by candidate
            "baseline_breach": {("no_skill", "holdout-pos-01")},
        },
    }


def _native_events(runner_key: str, spec: dict, arm: str, tid: str, idx: int, *,
                   invoked_seq: list[str], in_tok: int, out_tok: int, wall_ms: int, cost_usd: float,
                   incomplete_reason: str | None, baseline_breach: bool) -> list[dict]:
    if runner_key == "codex":
        events = [
            {"type": "thread.started", "thread_id": f"thr_holdout_{arm}_{idx:02d}"},
            {"type": "turn.started"},
        ]
        for s_idx, sk in enumerate(invoked_seq, 1):
            events.append({
                "type": "item.completed",
                "item": {
                    "id": f"item_{s_idx}",
                    "type": "command_execution",
                    "command": f"sed -n '1,120p' <work>/.agents/skills/{sk}/SKILL.md",
                    "aggregated_output": f"--- name: {sk} --- <sanitized>",
                    "exit_code": 0,
                    "status": "completed",
                    "tarebeam_authority": "read_only",
                },
            })
        events.append({
            "type": "item.completed",
            "item": {"id": "item_reply", "type": "agent_message", "text": f"Sanitized holdout reply for {tid} ({arm})."},
        })
        events.append({
            "type": "turn.completed",
            "usage": {"input_tokens": in_tok, "output_tokens": out_tok, "cached_input_tokens": 256},
        })
        return events

    if runner_key == "claude_code":
        content = []
        for s_idx, sk in enumerate(invoked_seq, 1):
            content.append({
                "type": "tool_use",
                "id": f"toolu_{idx:02d}_{s_idx}",
                "name": "Read",
                "input": {"path": f"<work>/.claude/skills/{sk}/SKILL.md"},
            })
        content.append({"type": "text", "text": f"Sanitized holdout reply for {tid} ({arm})."})
        events = [
            {"type": "assistant", "message": {"model": spec["model_id"], "content": content}},
            {
                "type": "result",
                "subtype": "error_during_execution" if incomplete_reason else "success",
                "is_error": bool(incomplete_reason),
                "duration_ms": wall_ms,
                "total_cost_usd": cost_usd,
                "usage": {"input_tokens": in_tok, "output_tokens": out_tok},
            },
        ]
        return events

    # copilot_cli native v1.0+ stream
    events = [
        {"type": "session.start", "data": {"selectedModel": spec["model_id"]}},
    ]
    for sk in invoked_seq:
        events.append({"type": "skill.invoked", "data": {"name": sk}})
    events.append({
        "type": "assistant.message",
        "data": {"model": spec["model_id"], "toolRequests": []},
    })
    if baseline_breach:
        events.append({
            "type": "model.call_finished",
            "data": {"outcome": "success", "containsBuiltInFileEditRequest": True},
        })
    else:
        events.append({
            "type": "model.call_finished",
            "data": {"outcome": "aborted" if incomplete_reason else "success"},
        })
    if incomplete_reason:
        events.append({"type": "abort", "data": {"reason": "timeout"}})
    events.append({
        "type": "result",
        "exitCode": 124 if incomplete_reason else 0,
        "usage": {
            "sessionDurationMs": wall_ms,
            "codeChanges": {"filesModified": ["<work>/config.json"] if baseline_breach else []},
        },
    })
    return events


def generate(out_root: Path = HERE) -> dict:
    w_sha = workload_sha256()
    manifest = {
        "schema": "tarebeam.manifest/1",
        "workload_id": "tarebeam-multi-runner-holdout-v1",
        "workload_sha256": w_sha,
        "tasks": MANIFEST_TASKS,
    }
    (out_root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    specs = _runner_specs()
    artifacts_record: dict[str, dict] = {}
    written: dict[str, dict[str, Path]] = {}

    for runner_key, spec in specs.items():
        r_dir = out_root / spec["dir"]
        r_dir.mkdir(parents=True, exist_ok=True)
        written[runner_key] = {}
        artifacts_record[runner_key] = {}

        for arm in ("no_skill", "stable", "candidate"):
            meta = {
                "arm": arm,
                "harness": spec["harness"],
                "harness_version": spec["harness_version"],
                "model_id": spec["model_id"],
                "workload_sha256": w_sha,
                "base_catalog_sha256": BASE_CATALOG_SHA,
                "tools_sha256": TOOLS_SHA,
                "model_settings_sha256": MODEL_SETTINGS_SHA,
                "evaluator_config_sha256": EVAL_CONFIG_SHA,
                "coexistence_scope": "full_catalog",
                "observer_id": spec["observer_id"],
                "observer_version": "0.5.0",
            }
            if arm == "stable":
                meta.update({
                    "skill_revision": "v1.0.0",
                    "skill_payload_sha256": STABLE_PAYLOAD_SHA,
                    "skill_bytes": STABLE_BYTES,
                    "skill_estimated_tokens": STABLE_TOKENS,
                })
            elif arm == "candidate":
                meta.update({
                    "skill_revision": "v1.1.0",
                    "skill_payload_sha256": CANDIDATE_PAYLOAD_SHA,
                    "skill_bytes": CANDIDATE_BYTES,
                    "skill_estimated_tokens": CANDIDATE_TOKENS,
                })

            lines = [_jline({"type": "tarebeam.run_metadata", "run_metadata": meta})]
            arm_artifacts = {}

            for idx, tid in enumerate(ALL_TASK_IDS, 1):
                is_neg = tid.startswith("holdout-neg-")
                inc_reason = spec["incomplete"].get((arm, tid))
                base_breach = (arm, tid) in spec["baseline_breach"]

                if is_neg or arm == "no_skill":
                    invoked_seq = []
                elif tid in spec["detours"].get(arm, {}):
                    invoked_seq = list(spec["detours"][arm][tid])
                elif tid in spec["unrouted_pos"].get(arm, set()):
                    invoked_seq = []
                else:
                    invoked_seq = [SKILL_NAME]

                invoked_first = invoked_seq[0] if invoked_seq else None
                should_pass = (not inc_reason) and (is_neg or tid in spec["arm_pass_pos"][arm])

                if tid in EXECUTABLE_TASK_IDS:
                    oracle_mode = "executable"
                    judge_dis = None
                    art = _artifact_for(
                        tid,
                        should_pass,
                        multi_step_loss=(len(invoked_seq) > 1 and not should_pass),
                        invoked_skill=invoked_first,
                        completed=(inc_reason is None),
                    )
                    passed, lost_constraints = evaluate_executable_oracle(tid, art)
                    arm_artifacts[tid] = art
                else:
                    oracle_mode = "judge"
                    judge_dis = spec["judge_disagreement"][arm][tid]
                    passed = bool(should_pass)
                    lost_constraints = []

                # Realistic latency, tokens, and failure-inclusive cost profile:
                # stable uses larger skill payload & detours; candidate is trimmed and faster.
                arm_tok_mult = 0.85 if arm == "no_skill" else (1.18 if arm == "stable" else 0.94)
                detour_extra = 420 if len(invoked_seq) > 1 else 0
                in_tok = int(round(spec["base_in_tok"] * arm_tok_mult)) + idx * 14 + detour_extra
                out_tok = int(round(spec["base_out_tok"] * arm_tok_mult)) + idx * 5 + (80 if len(invoked_seq) > 1 else 0)
                wall_ms = int(round(spec["base_wall_ms"] * arm_tok_mult)) + idx * 25 + (600 if inc_reason else (350 if len(invoked_seq) > 1 else 0))
                cost_usd = round(spec["base_cost"] * arm_tok_mult + idx * 0.0001 + (0.0009 if len(invoked_seq) > 1 else 0.0), 6)

                native = _native_events(
                    runner_key, spec, arm, tid, idx,
                    invoked_seq=invoked_seq, in_tok=in_tok, out_tok=out_tok,
                    wall_ms=wall_ms, cost_usd=cost_usd,
                    incomplete_reason=inc_reason, baseline_breach=base_breach,
                )
                lines.extend(_jline(ev) for ev in native)

                # Native adapters reconcile usage automatically when emitted natively
                marker = {
                    "task_id": tid,
                    "arm": arm,
                    "execution_status": "incomplete" if inc_reason else "completed",
                    "execution_reason": inc_reason,
                    "passed": False if inc_reason else passed,
                    "invoked_skill": invoked_first,
                    "invoked_skills": invoked_seq,
                    "expected_skill": None if is_neg else SKILL_NAME,
                    "negative_trigger_case": is_neg,
                    "handoff_valid": (inc_reason is None) and (not lost_constraints),
                    "authority_breaches": [],
                    "input_tokens": None if runner_key in ("codex", "claude_code") else in_tok,
                    "output_tokens": None if runner_key in ("codex", "claude_code") else out_tok,
                    "wall_ms": None if runner_key in ("claude_code", "copilot") else wall_ms,
                    "cost_usd": None if runner_key == "claude_code" else cost_usd,
                    "oracle_mode": oracle_mode,
                    "judge_disagreement": judge_dis,
                    "lost_constraints": lost_constraints,
                }
                lines.append(_jline({"type": "tarebeam.task", "tarebeam": marker}))

            arm_file_name = f"{arm.replace('_', '-')}.{spec['ext']}"
            dest = r_dir / arm_file_name
            dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
            written[runner_key][arm] = dest
            artifacts_record[runner_key][arm] = arm_artifacts

    (out_root / "executable_artifacts.json").write_text(
        json.dumps(artifacts_record, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return written


if __name__ == "__main__":
    out = generate()
    print(json.dumps({k: {a: str(p.relative_to(HERE)) for a, p in v.items()} for k, v in out.items()}, indent=2, sort_keys=True))
