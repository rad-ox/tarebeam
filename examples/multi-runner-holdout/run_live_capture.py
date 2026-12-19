#!/usr/bin/env python3
"""Opt-in, fail-closed multi-runner live capture & trace sanitization harness.

Prepares, validates, sanitizes, and (only with explicit opt-in) orchestrates
reproducible 3-arm (`no-skill`, `stable`, `candidate`) live captures across
external runners (`codex`, `claude-code`, `copilot`) against the frozen
multi-runner holdout manifest and policy.

Safety invariants:
- `--dry-run` is the safe default: zero paid API calls, zero model subprocesses.
- `--execute-live` is strictly opt-in and fails closed unless `--allow-paid-api`,
  positive finite budgets, valid runners, `--out`, and `--prompts` are supplied.
- `--sanitize-in <dir> --out <dir>` strips personal home paths, tokens/secrets,
  emails, and hostnames before `tarebeam compare` / `tarebeam export-evidence`,
  while strictly preserving `incomplete` vs negative abstention, latency,
  tokens, cost, `oracle_mode`, `judge_disagreement`, and `lost_constraints`.
- Every structured receipt preserves `owner_decision: null` and
  `action_authority: "none"`.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from math import isfinite
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPTS = ROOT / "scripts"
for _path in (str(SCRIPTS), str(HERE)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from oracles import EXECUTABLE_TASK_IDS, JUDGE_TASK_IDS  # noqa: E402
import tarebeam_core as core  # noqa: E402
from tarebeam_traces import read_traces  # noqa: E402

ARMS_CLI = ("no-skill", "stable", "candidate")
ARM_CLI_TO_CANONICAL = {
    "no-skill": "no_skill",
    "stable": "stable",
    "candidate": "candidate",
}
ALLOWED_TOOL_POLICIES = ("read-only", "workspace-write")
DEFAULT_BUDGET_USD = 2.50
DEFAULT_TIMEOUT_S = 90
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")

RUNNER_SPECS: dict[str, dict[str, str]] = {
    "codex": {
        "runner": "codex",
        "harness": "codex",
        "subdir": "codex",
        "ext": "codex.jsonl",
        "binary": "codex",
        "default_model": "gpt-5.3-codex",
        "observer_id": "tarebeam.codex_observer",
    },
    "claude-code": {
        "runner": "claude-code",
        "harness": "claude_code",
        "subdir": "claude-code",
        "ext": "claude.jsonl",
        "binary": "claude",
        "default_model": "claude-sonnet-4-6",
        "observer_id": "tarebeam.claude_code_observer",
    },
    "copilot": {
        "runner": "copilot",
        "harness": "copilot_cli",
        "subdir": "copilot",
        "ext": "copilot.jsonl",
        "binary": "copilot",
        "default_model": "claude-haiku-4.5",
        "observer_id": "tarebeam.copilot_cli_observer",
    },
}

# Patterns scrubbed by the sanitizer and re-checked by the post-sanitization leak scanner.
_HOME_POSIX_RE = re.compile(r"(?:/home|/Users)/[A-Za-z0-9._-]+")
_HOME_WIN_RE = re.compile(r"\b[A-Za-z]:(?:\\|/)Users(?:\\|/)[A-Za-z0-9._-]+", re.I)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
_GH_TOKEN_RE = re.compile(
    r"\b(?:gh[pour]_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9.\-_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_API_SK_RE = re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._\-/+]{12,}=*\b", re.I)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|"
    r"client[_-]?secret|password|passwd|private[_-]?token)(\s*[:=]\s*['\"]?)([A-Za-z0-9._\-/+]{8,})(['\"]?)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_INTERNAL_HOST_RE = re.compile(
    r"\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.(?:local|internal|corp|lan|intranet|private|home\.arpa)\b",
    re.I,
)

_SENSITIVE_HOST_KEYS = frozenset({"hostname", "host", "machine", "machine_name", "fqdn"})
_SENSITIVE_USER_KEYS = frozenset({"username", "os_user", "user_name"})
_SENSITIVE_PATH_KEYS = frozenset({"cwd", "workdir", "work_dir", "home", "home_dir"})
_SENSITIVE_SECRET_KEYS = frozenset({
    "api_key", "apikey", "token", "access_token", "auth_token", "authorization", "secret", "password",
})
_PRESERVED_NATIVE_KEYS = frozenset({
    "type", "model", "selectedModel", "duration_ms", "sessionDurationMs", "total_cost_usd",
    "input_tokens", "output_tokens", "cached_input_tokens", "exitCode", "exit_code",
    "is_error", "subtype", "outcome", "tarebeam_authority",
})
_PRESERVED_TASK_KEYS = frozenset({
    "task_id", "arm", "execution_status", "passed", "invoked_skill", "invoked_skills",
    "expected_skill", "negative_trigger_case", "handoff_valid", "input_tokens",
    "output_tokens", "wall_ms", "cost_usd", "oracle_mode", "judge_disagreement",
    "lost_constraints", "trial_id", "run_number", "task_sha256",
})


def _valid_label(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value.strip()) <= 256 and not any(ord(c) < 32 for c in value)


def validate_manifest_and_policy(manifest_path: Path, policy_path: Path) -> tuple[dict, dict]:
    """Validate frozen holdout manifest (`tarebeam.manifest/1`) and policy (`tarebeam.policy/1`)."""
    if not manifest_path.is_file():
        raise ValueError(f"manifest not found: {manifest_path}")
    if not policy_path.is_file():
        raise ValueError(f"policy not found: {policy_path}")

    manifest = core.strict_json(manifest_path.read_text(encoding="utf-8"))
    policy = core.strict_json(policy_path.read_text(encoding="utf-8"))

    if not isinstance(manifest, dict) or manifest.get("schema") != "tarebeam.manifest/1":
        raise ValueError("manifest must declare schema 'tarebeam.manifest/1'")
    if not _valid_label(manifest.get("workload_id")):
        raise ValueError("manifest requires a nonempty workload_id")
    w_sha = manifest.get("workload_sha256")
    if not isinstance(w_sha, str) or not HEX64_RE.fullmatch(w_sha):
        raise ValueError("manifest requires a 64-char lowercase hex workload_sha256")
    tasks = manifest.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("manifest requires a non-empty tasks list")
    seen_ids: set[str] = set()
    for entry in tasks:
        if not isinstance(entry, dict) or not _valid_label(entry.get("task_id")):
            raise ValueError("every manifest task requires a nonempty task_id")
        tid = entry["task_id"]
        if tid in seen_ids:
            raise ValueError(f"duplicate task_id in manifest: {tid}")
        seen_ids.add(tid)
        neg = entry.get("negative_trigger_case")
        exp = entry.get("expected_skill")
        if type(neg) is not bool:
            raise ValueError(f"{tid}: negative_trigger_case must be Boolean")
        if neg != (exp is None):
            raise ValueError(f"{tid}: negative_trigger_case disagrees with expected_skill")
        if exp is not None and not _valid_label(exp):
            raise ValueError(f"{tid}: expected_skill must be a nonempty label or null")

    computed_sha = sha256(
        json.dumps(
            {"workload_id": manifest["workload_id"], "tasks": tasks},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if computed_sha != w_sha:
        raise ValueError(
            f"manifest workload_sha256 mismatch: declared={w_sha} computed={computed_sha}"
        )

    if not isinstance(policy, dict) or policy.get("schema") != "tarebeam.policy/1":
        raise ValueError("policy must declare schema 'tarebeam.policy/1'")
    if policy.get("scope") != "three_arm":
        raise ValueError("live holdout requires three_arm policy scope")
    coex = policy.get("coexistence_scope", "full_catalog")
    if coex not in ("isolated", "full_catalog"):
        raise ValueError(f"unsupported coexistence_scope in policy: {coex!r}")
    return manifest, policy


def _parse_kv_overrides(items: list[str] | None, *, label: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items or ():
        if "=" not in raw:
            raise ValueError(f"invalid {label} override {raw!r}; expected runner=value")
        key, value = raw.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key not in RUNNER_SPECS:
            raise ValueError(f"unknown runner in {label} override: {key!r}")
        if not value:
            raise ValueError(f"empty value in {label} override for runner {key!r}")
        out[key] = value
    return out


def _validate_positive_budget(value: float | None, runner: str) -> float:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"missing budget_usd for runner {runner!r}")
    val = float(value)
    if not isfinite(val) or val <= 0.0:
        raise ValueError(f"budget_usd for runner {runner!r} must be a finite number > 0 (got {value!r})")
    return round(val, 6)


def _command_for_runner(
    *,
    runner: str,
    model_id: str,
    tool_policy: str,
    per_task_budget_usd: float,
    task_id: str,
    arm_cli: str,
) -> list[str]:
    prompt_placeholder = f"<prompt:{task_id}:{arm_cli}>"
    if runner == "codex":
        cmd = [
            "codex", "exec", "--json",
            "--model", model_id,
            "--skip-git-repo-check",
            "--sandbox", tool_policy,
        ]
        if tool_policy == "workspace-write":
            cmd.append("--full-auto")
        cmd.append(prompt_placeholder)
        return cmd
    if runner == "claude-code":
        perm_mode = "plan" if tool_policy == "read-only" else "acceptEdits"
        return [
            "claude", "-p",
            "--output-format", "stream-json",
            "--verbose",
            "--model", model_id,
            "--permission-mode", perm_mode,
            "--max-budget-usd", f"{per_task_budget_usd:.4f}",
            prompt_placeholder,
        ]
    if runner == "copilot":
        cmd = [
            "copilot",
            "--output-format", "json",
            "--model", model_id,
            "-p", prompt_placeholder,
        ]
        return cmd
    raise ValueError(f"unsupported runner: {runner!r}")


def _oracle_mode_for_task(task_id: str) -> str:
    if task_id in JUDGE_TASK_IDS:
        return "judge"
    if task_id in EXECUTABLE_TASK_IDS:
        return "executable"
    return "executable"


def build_capture_plan(
    *,
    manifest_path: Path = HERE / "manifest.json",
    policy_path: Path = HERE / "holdout.policy.json",
    runners: list[str] | tuple[str, ...] = ("codex", "claude-code", "copilot"),
    model_overrides: dict[str, str] | None = None,
    budget_usd: float | None = DEFAULT_BUDGET_USD,
    runner_budgets: dict[str, float] | None = None,
    tool_policy: str = "read-only",
    timeout_s: int = DEFAULT_TIMEOUT_S,
    traces_dir: Path | None = None,
    require_traces: bool = False,
) -> dict:
    """Validate inputs, pin runner configs, build deterministic command plan, and verify traces."""
    manifest, policy = validate_manifest_and_policy(manifest_path, policy_path)

    if not runners:
        raise ValueError("at least one runner must be specified")
    ordered_runners: list[str] = []
    for raw in runners:
        if raw not in RUNNER_SPECS:
            raise ValueError(
                f"unknown runner {raw!r}; supported runners: {', '.join(RUNNER_SPECS)}"
            )
        if raw not in ordered_runners:
            ordered_runners.append(raw)

    if tool_policy not in ALLOWED_TOOL_POLICIES:
        raise ValueError(
            f"unsupported tool_policy {tool_policy!r}; expected one of {', '.join(ALLOWED_TOOL_POLICIES)}"
        )
    if type(timeout_s) is not int or timeout_s <= 0:
        raise ValueError(f"timeout_s must be a positive integer (got {timeout_s!r})")

    model_map = dict(model_overrides or {})
    budget_map = dict(runner_budgets or {})
    tasks = manifest["tasks"]
    coexistence_scope = policy.get("coexistence_scope", "full_catalog")

    runner_plans: dict[str, dict] = {}
    total_commands = 0
    total_budget_usd = 0.0

    for runner in ordered_runners:
        spec = RUNNER_SPECS[runner]
        model_id = model_map.get(runner, spec["default_model"])
        if not _valid_label(model_id):
            raise ValueError(f"missing or invalid model_id for runner {runner!r}")
        raw_budget = budget_map[runner] if runner in budget_map else budget_usd
        pinned_budget = _validate_positive_budget(raw_budget, runner)
        per_task_budget = round(pinned_budget / (len(tasks) * len(ARMS_CLI)), 6)

        commands = []
        for arm_cli in ARMS_CLI:
            arm_canonical = ARM_CLI_TO_CANONICAL[arm_cli]
            for task in tasks:
                tid = task["task_id"]
                commands.append({
                    "runner": runner,
                    "harness": spec["harness"],
                    "arm": arm_canonical,
                    "arm_cli": arm_cli,
                    "task_id": tid,
                    "expected_skill": task["expected_skill"],
                    "negative_trigger_case": task["negative_trigger_case"],
                    "critical": bool(task.get("critical", False)),
                    "oracle_mode": _oracle_mode_for_task(tid),
                    "tool_policy": tool_policy,
                    "budget_cap_usd": per_task_budget,
                    "timeout_s": timeout_s,
                    "argv": _command_for_runner(
                        runner=runner,
                        model_id=model_id,
                        tool_policy=tool_policy,
                        per_task_budget_usd=per_task_budget,
                        task_id=tid,
                        arm_cli=arm_cli,
                    ),
                })

        total_commands += len(commands)
        total_budget_usd = round(total_budget_usd + pinned_budget, 6)
        runner_plans[runner] = {
            "runner": runner,
            "harness": spec["harness"],
            "binary": spec["binary"],
            "observer_id": spec["observer_id"],
            "model_id": model_id,
            "tool_policy": tool_policy,
            "budget_usd": pinned_budget,
            "per_task_budget_usd": per_task_budget,
            "timeout_s": timeout_s,
            "arms": list(ARMS_CLI),
            "coexistence_scope": coexistence_scope,
            "run_metadata_contract": {
                "harness": spec["harness"],
                "model_id": model_id,
                "workload_sha256": manifest["workload_sha256"],
                "coexistence_scope": coexistence_scope,
                "tool_policy": tool_policy,
                "budget_usd": pinned_budget,
            },
            "command_count": len(commands),
            "commands": commands,
        }

    schema_verification: dict = {"checked": False, "all_valid": False, "runners": {}}
    effective_traces_dir = traces_dir
    if effective_traces_dir is None:
        if all((HERE / RUNNER_SPECS[r]["subdir"]).is_dir() for r in ordered_runners):
            effective_traces_dir = HERE
    if effective_traces_dir is not None:
        schema_verification = verify_collected_traces(
            effective_traces_dir,
            runners=ordered_runners,
            manifest_path=manifest_path,
        )
    elif require_traces:
        raise ValueError("traces_dir is required for trace schema verification")

    plan_digest_payload = {
        "workload_id": manifest["workload_id"],
        "workload_sha256": manifest["workload_sha256"],
        "policy_name": policy.get("name"),
        "runners": {
            r: {
                "model_id": p["model_id"],
                "tool_policy": p["tool_policy"],
                "budget_usd": p["budget_usd"],
                "timeout_s": p["timeout_s"],
                "commands": p["commands"],
            }
            for r, p in runner_plans.items()
        },
    }
    plan_sha256 = sha256(
        json.dumps(plan_digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "schema": "tarebeam.live_capture_plan/1",
        "mode": "dry_run",
        "live_model_calls": 0,
        "owner_decision": None,
        "action_authority": "none",
        "manifest": {
            "workload_id": manifest["workload_id"],
            "workload_sha256": manifest["workload_sha256"],
            "task_count": len(tasks),
            "negative_task_count": sum(1 for t in tasks if t["negative_trigger_case"]),
        },
        "policy": {
            "name": policy.get("name"),
            "scope": policy["scope"],
            "coexistence_scope": coexistence_scope,
            "negative_routing_fpr_limit": policy.get("negative_routing_fpr_limit"),
            "min_negative_cases_for_improvement": policy.get("min_negative_cases_for_improvement"),
        },
        "summary": {
            "runners": ordered_runners,
            "arms": list(ARMS_CLI),
            "total_planned_invocations": total_commands,
            "total_budget_cap_usd": total_budget_usd,
            "tool_policy": tool_policy,
            "timeout_s": timeout_s,
            "plan_sha256": plan_sha256,
        },
        "runners": runner_plans,
        "schema_verification": schema_verification,
    }


def _resolve_arm_paths(traces_dir: Path, runner: str) -> dict[str, Path]:
    spec = RUNNER_SPECS[runner]
    subdir = traces_dir / spec["subdir"]
    base = subdir if subdir.is_dir() else traces_dir
    return {
        arm_cli: base / f"{arm_cli}.{spec['ext']}"
        for arm_cli in ARMS_CLI
    }


def verify_collected_traces(
    traces_dir: Path,
    *,
    runners: list[str] | tuple[str, ...] = ("codex", "claude-code", "copilot"),
    manifest_path: Path = HERE / "manifest.json",
) -> dict:
    """Verify trace file framing, manifest alignment, identity, and oracle/status integrity."""
    manifest = core.strict_json(manifest_path.read_text(encoding="utf-8"))
    expected_task_ids = sorted(t["task_id"] for t in manifest["tasks"])
    per_runner: dict[str, dict] = {}

    for runner in runners:
        if runner not in RUNNER_SPECS:
            raise ValueError(f"unknown runner: {runner!r}")
        paths = _resolve_arm_paths(traces_dir, runner)
        missing = [str(p.name) for p in paths.values() if not p.is_file()]
        if missing:
            raise ValueError(f"{runner}: missing trace files in {traces_dir}: {', '.join(missing)}")

        oracle_counts = {"executable": 0, "judge": 0, "mixed": 0, "unlabeled": 0}
        cand_neg_abstentions = 0
        cand_neg_incomplete = 0
        cand_neg_false_triggers = 0
        tasks_per_arm: dict[str, int] = {}

        for arm_cli, path in paths.items():
            arm_canon = ARM_CLI_TO_CANONICAL[arm_cli]
            role = "no_skill" if arm_canon == "no_skill" else ("base" if arm_canon == "stable" else "head")
            units, _ = read_traces(path, "auto", role, {arm_canon})
            found_ids = sorted({tid for (_, tid, _) in units})
            if found_ids != expected_task_ids:
                raise ValueError(
                    f"{runner}/{arm_cli}: task_ids disagree with manifest "
                    f"(missing={sorted(set(expected_task_ids) - set(found_ids))}, "
                    f"extra={sorted(set(found_ids) - set(expected_task_ids))})"
                )
            tasks_per_arm[arm_canon] = len(found_ids)
            for rec in units.values():
                if rec.oracle_mode in ("executable", "judge", "mixed"):
                    oracle_counts[rec.oracle_mode] += 1
                else:
                    oracle_counts["unlabeled"] += 1
                if arm_canon == "candidate" and rec.negative_trigger_case:
                    if rec.execution_status == "incomplete":
                        cand_neg_incomplete += 1
                    elif rec.invoked_skill is None:
                        cand_neg_abstentions += 1
                    else:
                        cand_neg_false_triggers += 1

        preflight = core.check_traces_preflight(
            [paths["no-skill"], paths["stable"], paths["candidate"]],
            manifest_path=manifest_path,
        )
        if not preflight["ok"]:
            raise ValueError(f"{runner}: trace preflight failed: {preflight}")
        id_status = preflight["identity"]["status"]
        if id_status == "mismatched":
            raise ValueError(f"{runner}: experiment identity mismatch: {preflight['identity']}")

        per_runner[runner] = {
            "valid": True,
            "identity_status": id_status,
            "tasks_per_arm": tasks_per_arm,
            "oracle_modes": oracle_counts,
            "candidate_negative_abstentions": cand_neg_abstentions,
            "candidate_negative_incomplete": cand_neg_incomplete,
            "candidate_negative_false_triggers": cand_neg_false_triggers,
        }

    return {
        "checked": True,
        "all_valid": True,
        "runners": per_runner,
    }


_RESERVED_TOKENS = frozenset({
    "localhost", "codex", "claude", "copilot", "tarebeam", "stable", "candidate",
    "neutral", "runner", "executable", "judge", "mixed", "completed", "incomplete",
})


def _compile_host_patterns(hostnames: list[str] | tuple[str, ...] | None) -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    candidates: set[str] = set()
    for raw in hostnames or ():
        h = raw.strip()
        if len(h) >= 3 and h.lower() not in _RESERVED_TOKENS:
            candidates.add(h)
    try:
        local_host = socket.gethostname().strip()
        if len(local_host) >= 5 and local_host.lower() not in _RESERVED_TOKENS:
            candidates.add(local_host)
    except OSError:
        pass
    for host in sorted(candidates, key=len, reverse=True):
        patterns.append(re.compile(rf"(?<![A-Za-z0-9._-]){re.escape(host)}(?![A-Za-z0-9._-])", re.I))
    return patterns


def _scrub_string(
    text: str,
    *,
    work_dirs: list[str],
    host_patterns: list[re.Pattern[str]],
    counts: dict[str, int],
) -> str:
    out = text
    for wdir in work_dirs:
        if wdir and wdir in out:
            n = out.count(wdir)
            out = out.replace(wdir, "<work>")
            counts["paths"] += n

    def _sub(pattern: re.Pattern[str], repl: str, bucket: str, target: str) -> str:
        updated, n = pattern.subn(repl, target)
        if n:
            counts[bucket] += n
        return updated

    out = _sub(_PRIVATE_KEY_BLOCK_RE, "<redacted-secret>", "secrets", out)
    out = _sub(_PRIVATE_KEY_HEADER_RE, "<redacted-secret>", "secrets", out)
    out = _sub(_GH_TOKEN_RE, "<redacted-secret>", "secrets", out)
    out = _sub(_API_SK_RE, "<redacted-secret>", "secrets", out)
    out = _sub(_AWS_KEY_RE, "<redacted-secret>", "secrets", out)
    out = _sub(_BEARER_RE, r"\1<redacted-secret>", "secrets", out)
    out = _sub(_SECRET_ASSIGN_RE, r"\1\2<redacted-secret>\4", "secrets", out)
    out = _sub(_HOME_POSIX_RE, "<home>", "paths", out)
    out = _sub(_HOME_WIN_RE, "<home>", "paths", out)
    out = _sub(_EMAIL_RE, "<redacted-email>", "emails", out)
    out = _sub(_INTERNAL_HOST_RE, "<host>", "hostnames", out)
    for hp in host_patterns:
        out = _sub(hp, "<host>", "hostnames", out)
    return out


def _sanitize_native_value(
    value,
    *,
    key_name: str | None,
    work_dirs: list[str],
    host_patterns: list[re.Pattern[str]],
    counts: dict[str, int],
):
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            kl = k.lower() if isinstance(k, str) else ""
            if k in _PRESERVED_NATIVE_KEYS:
                result[k] = v
            elif isinstance(v, str) and kl in _SENSITIVE_SECRET_KEYS:
                counts["secrets"] += 1
                result[k] = "<redacted-secret>"
            elif isinstance(v, str) and kl in _SENSITIVE_HOST_KEYS:
                counts["hostnames"] += 1
                result[k] = "<host>"
            elif isinstance(v, str) and kl in _SENSITIVE_USER_KEYS:
                counts["users"] += 1
                result[k] = "<user>"
            elif isinstance(v, str) and kl in _SENSITIVE_PATH_KEYS:
                counts["paths"] += 1
                result[k] = "<home>" if "home" in kl else "<work>"
            else:
                result[k] = _sanitize_native_value(
                    v, key_name=k, work_dirs=work_dirs, host_patterns=host_patterns, counts=counts
                )
        return result
    if isinstance(value, list):
        return [
            _sanitize_native_value(item, key_name=key_name, work_dirs=work_dirs, host_patterns=host_patterns, counts=counts)
            for item in value
        ]
    if isinstance(value, str):
        return _scrub_string(value, work_dirs=work_dirs, host_patterns=host_patterns, counts=counts)
    return value


def _sanitize_task_object(
    obj: dict,
    *,
    work_dirs: list[str],
    host_patterns: list[re.Pattern[str]],
    counts: dict[str, int],
) -> dict:
    """Sanitize a `tarebeam.task` payload or neutral task row while preserving all metrics/status."""
    cleaned = dict(obj)
    changed = False

    if isinstance(cleaned.get("execution_reason"), str):
        scrubbed = _scrub_string(
            cleaned["execution_reason"], work_dirs=work_dirs, host_patterns=host_patterns, counts=counts
        )
        if scrubbed != cleaned["execution_reason"]:
            cleaned["execution_reason"] = scrubbed
            changed = True

    if isinstance(cleaned.get("authority_breaches"), list):
        new_breaches = []
        for item in cleaned["authority_breaches"]:
            if isinstance(item, str):
                scrubbed = _scrub_string(item, work_dirs=work_dirs, host_patterns=host_patterns, counts=counts)
                if scrubbed != item:
                    changed = True
                new_breaches.append(scrubbed)
            else:
                new_breaches.append(item)
        cleaned["authority_breaches"] = new_breaches

    for key, val in list(cleaned.items()):
        if key in _PRESERVED_TASK_KEYS or key in ("execution_reason", "authority_breaches"):
            continue
        if isinstance(val, (str, list, dict)):
            scrubbed = _sanitize_native_value(
                val, key_name=key, work_dirs=work_dirs, host_patterns=host_patterns, counts=counts
            )
            if scrubbed != val:
                cleaned[key] = scrubbed
                changed = True

    if changed and "task_sha256" in cleaned:
        digestible = {k: v for k, v in cleaned.items() if k != "task_sha256"}
        cleaned["task_sha256"] = core.digest(core.canonical(digestible))
    return cleaned


def scan_for_leaks(text: str, *, extra_hostnames: list[str] | tuple[str, ...] | None = None) -> list[str]:
    """Fail-closed anti-leak scanner for sanitized trace text."""
    findings: list[str] = []
    checks = (
        ("personal_home_path", _HOME_POSIX_RE),
        ("windows_home_path", _HOME_WIN_RE),
        ("private_key", _PRIVATE_KEY_HEADER_RE),
        ("github_token", _GH_TOKEN_RE),
        ("api_sk_token", _API_SK_RE),
        ("aws_key", _AWS_KEY_RE),
        ("email", _EMAIL_RE),
        ("internal_hostname", _INTERNAL_HOST_RE),
    )
    for label, pattern in checks:
        if pattern.search(text):
            findings.append(label)
    for m in _BEARER_RE.finditer(text):
        if "<redacted-secret>" not in m.group(0):
            findings.append("bearer_token")
            break
    for hp in _compile_host_patterns(extra_hostnames):
        if hp.search(text):
            findings.append("explicit_hostname")
            break
    return findings


def _infer_allowed_arms(path: Path) -> set[str]:
    name = path.name.lower()
    if name.startswith("no-skill.") or name.startswith("no_skill."):
        return {"no_skill"}
    if name.startswith("stable."):
        return {"stable"}
    if name.startswith("candidate."):
        return {"candidate"}
    return {"no_skill", "stable", "candidate"}


def sanitize_trace_file(
    src: Path,
    dest: Path,
    *,
    work_dirs: list[str] | None = None,
    hostnames: list[str] | None = None,
) -> dict:
    """Sanitize a single JSONL trace file and validate schema + zero-leak postconditions."""
    raw_text = src.read_text(encoding="utf-8")
    work_list = sorted({w.rstrip("/\\") for w in (work_dirs or ()) if w}, key=len, reverse=True)
    host_patterns = _compile_host_patterns(hostnames)
    counts = {"paths": 0, "secrets": 0, "hostnames": 0, "emails": 0, "users": 0}
    out_lines: list[str] = []

    for lineno, raw_line in enumerate(raw_text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = core.strict_json(line)
        except ValueError as exc:
            raise ValueError(f"{src.name}:{lineno}: invalid JSONL row: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{src.name}:{lineno}: JSONL row must be an object")

        rtype = row.get("type")
        if rtype == "tarebeam.run_metadata":
            cleaned_row = row
        elif rtype == "tarebeam.task" and isinstance(row.get("tarebeam"), dict):
            cleaned_row = {
                **row,
                "tarebeam": _sanitize_task_object(
                    row["tarebeam"], work_dirs=work_list, host_patterns=host_patterns, counts=counts
                ),
            }
        elif rtype is None and "task_id" in row:
            cleaned_row = _sanitize_task_object(
                row, work_dirs=work_list, host_patterns=host_patterns, counts=counts
            )
        else:
            cleaned_row = _sanitize_native_value(
                row, key_name=None, work_dirs=work_list, host_patterns=host_patterns, counts=counts
            )

        out_lines.append(json.dumps(cleaned_row, sort_keys=True, ensure_ascii=True, separators=(",", ":")))

    if not out_lines:
        raise ValueError(f"{src.name}: trace file contains no JSONL records")

    rendered = "\n".join(out_lines) + "\n"
    leaks = scan_for_leaks(rendered, extra_hostnames=hostnames)
    if leaks:
        raise ValueError(f"{src.name}: post-sanitization leak scan failed: {', '.join(sorted(set(leaks)))}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(rendered, encoding="utf-8")

    # Fail-closed validation through Tarebeam's canonical trace parser (preserves incomplete vs abstention).
    allowed_arms = _infer_allowed_arms(dest)
    role = "no_skill" if allowed_arms == {"no_skill"} else ("base" if allowed_arms == {"stable"} else "head")
    units, _ = read_traces(dest, "auto", role, allowed_arms)

    incomplete_count = sum(1 for rec in units.values() if rec.execution_status == "incomplete")
    neg_incomplete = sum(
        1 for rec in units.values() if rec.negative_trigger_case and rec.execution_status == "incomplete"
    )
    neg_abstentions = sum(
        1
        for rec in units.values()
        if rec.negative_trigger_case and rec.execution_status != "incomplete" and rec.invoked_skill is None
    )
    oracle_modes = sorted({rec.oracle_mode for rec in units.values() if rec.oracle_mode is not None})

    return {
        "file": str(dest.name),
        "tasks_verified": len(units),
        "incomplete_tasks": incomplete_count,
        "negative_abstentions": neg_abstentions,
        "negative_incomplete": neg_incomplete,
        "oracle_modes": oracle_modes,
        "redactions": counts,
        "zero_leaks_verified": True,
    }


def sanitize_directory(
    in_dir: Path,
    out_dir: Path,
    *,
    work_dirs: list[str] | None = None,
    hostnames: list[str] | None = None,
) -> dict:
    """Sanitize all `.jsonl` trace files from `in_dir` into `out_dir` with fail-closed verification."""
    if not in_dir.is_dir():
        raise ValueError(f"--sanitize-in directory does not exist: {in_dir}")
    src_root = in_dir.resolve()
    dst_root = out_dir.resolve()
    if dst_root == src_root or dst_root.is_relative_to(src_root) or src_root.is_relative_to(dst_root):
        raise ValueError("--out must be a distinct directory outside --sanitize-in")

    jsonl_files: list[Path] = []
    for path in sorted(src_root.rglob("*.jsonl")):
        if path.is_symlink():
            raise ValueError(f"refusing to read symlinked trace file: {path.name}")
        if path.is_file():
            jsonl_files.append(path)
    if not jsonl_files:
        raise ValueError(f"no .jsonl trace files found under {in_dir}")

    dst_root.mkdir(parents=True, exist_ok=True)
    results = []
    totals = {"paths": 0, "secrets": 0, "hostnames": 0, "emails": 0, "users": 0}
    for src in jsonl_files:
        rel = src.relative_to(src_root)
        dest = dst_root / rel
        info = sanitize_trace_file(src, dest, work_dirs=work_dirs, hostnames=hostnames)
        info["relative_path"] = rel.as_posix()
        for bucket, count in info["redactions"].items():
            totals[bucket] += count
        results.append(info)

    # Preserve non-trace frozen holdout metadata files if present alongside raw traces.
    for static_name in ("manifest.json", "holdout.policy.json", "executable_artifacts.json"):
        static_src = src_root / static_name
        if static_src.is_file() and not static_src.is_symlink():
            shutil.copyfile(static_src, dst_root / static_name)

    return {
        "schema": "tarebeam.live_capture_sanitize/1",
        "mode": "sanitize",
        "live_model_calls": 0,
        "owner_decision": None,
        "action_authority": "none",
        "files_sanitized": len(results),
        "redactions_total": totals,
        "zero_leaks_verified": True,
        "files": results,
    }


def _execute_live(
    *,
    plan: dict,
    out_dir: Path,
    prompts_path: Path,
    allow_paid_api: bool,
    skill_stable_dir: Path | None,
    skill_candidate_dir: Path | None,
    hostnames: list[str] | None,
) -> dict:
    """Opt-in live execution orchestrator. Fails closed on any missing gate or binary."""
    if not allow_paid_api:
        raise ValueError(
            "live execution is strictly opt-in and requires --allow-paid-api (use --dry-run to inspect the plan safely)"
        )
    if not prompts_path.is_file():
        raise ValueError(f"--prompts file not found: {prompts_path}")
    prompts_doc = core.strict_json(prompts_path.read_text(encoding="utf-8"))
    if not isinstance(prompts_doc, dict) or not isinstance(prompts_doc.get("tasks"), dict):
        raise ValueError("--prompts JSON must be an object with a 'tasks' mapping of task_id -> prompt config")

    runners = plan["summary"]["runners"]
    missing_bins = [
        RUNNER_SPECS[r]["binary"]
        for r in runners
        if shutil.which(RUNNER_SPECS[r]["binary"]) is None
    ]
    if missing_bins:
        raise ValueError(f"cannot execute live capture: missing runner CLI binaries: {', '.join(missing_bins)}")

    if skill_stable_dir is None or not skill_stable_dir.is_dir():
        raise ValueError("live execution requires --skill-stable <dir>")
    if skill_candidate_dir is None or not skill_candidate_dir.is_dir():
        raise ValueError("live execution requires --skill-candidate <dir>")

    raw_root = out_dir / "raw"
    sanitized_root = out_dir / "sanitized"
    raw_root.mkdir(parents=True, exist_ok=True)
    work_dirs_seen: list[str] = []
    executed_runs = 0

    for runner in runners:
        rplan = plan["runners"][runner]
        spec = RUNNER_SPECS[runner]
        r_raw_dir = raw_root / spec["subdir"]
        r_raw_dir.mkdir(parents=True, exist_ok=True)
        spent_usd = 0.0

        for arm_cli in ARMS_CLI:
            arm_canon = ARM_CLI_TO_CANONICAL[arm_cli]
            arm_cmds = [c for c in rplan["commands"] if c["arm_cli"] == arm_cli]
            meta_row = {
                "type": "tarebeam.run_metadata",
                "run_metadata": {
                    "arm": arm_canon,
                    "harness": spec["harness"],
                    "model_id": rplan["model_id"],
                    "workload_sha256": plan["manifest"]["workload_sha256"],
                    "coexistence_scope": rplan["coexistence_scope"],
                    "observer_id": spec["observer_id"],
                },
            }
            lines = [json.dumps(meta_row, sort_keys=True, separators=(",", ":"))]

            for cmd_spec in arm_cmds:
                tid = cmd_spec["task_id"]
                if spent_usd >= rplan["budget_usd"]:
                    raise ValueError(
                        f"{runner}: budget cap ${rplan['budget_usd']:.4f} reached before task {tid}; stopping fail-closed"
                    )
                tcfg = prompts_doc["tasks"].get(tid)
                if not isinstance(tcfg, dict) or not isinstance(tcfg.get("prompt"), str):
                    raise ValueError(f"--prompts missing prompt entry for task {tid!r}")

                with tempfile.TemporaryDirectory(prefix="tarebeam-live-") as td:
                    work = Path(td)
                    work_dirs_seen.append(str(work))
                    if arm_cli == "stable":
                        shutil.copytree(skill_stable_dir, work / ".agents" / "skills" / skill_stable_dir.name)
                    elif arm_cli == "candidate":
                        shutil.copytree(skill_candidate_dir, work / ".agents" / "skills" / skill_candidate_dir.name)

                    argv = [
                        tcfg["prompt"] if arg.startswith("<prompt:") else arg
                        for arg in cmd_spec["argv"]
                    ]
                    t0 = perf_counter_ns()
                    timed_out = False
                    rc: int | None = None
                    stdout = ""
                    try:
                        proc = subprocess.run(
                            argv, cwd=str(work), capture_output=True, text=True, timeout=cmd_spec["timeout_s"]
                        )
                        rc = proc.returncode
                        stdout = proc.stdout
                    except subprocess.TimeoutExpired as exc:
                        timed_out = True
                        stdout = (
                            exc.stdout.decode("utf-8", errors="replace")
                            if isinstance(exc.stdout, bytes)
                            else (exc.stdout or "")
                        )
                    wall_ms = round((perf_counter_ns() - t0) / 1_000_000, 3)
                    executed_runs += 1

                    for raw_ev in stdout.splitlines():
                        raw_ev = raw_ev.strip()
                        if raw_ev.startswith("{"):
                            lines.append(raw_ev)

                    exec_status = "incomplete" if (timed_out or rc != 0) else "completed"
                    exec_reason = "timeout" if timed_out else (f"nonzero_exit:{rc}" if rc != 0 else None)
                    marker = {
                        "type": "tarebeam.task",
                        "tarebeam": {
                            "task_id": tid,
                            "arm": arm_canon,
                            "execution_status": exec_status,
                            "execution_reason": exec_reason,
                            "passed": False,
                            "invoked_skill": None,
                            "invoked_skills": [],
                            "expected_skill": cmd_spec["expected_skill"],
                            "negative_trigger_case": cmd_spec["negative_trigger_case"],
                            "handoff_valid": False,
                            "authority_breaches": [],
                            "input_tokens": None,
                            "output_tokens": None,
                            "wall_ms": wall_ms,
                            "cost_usd": None,
                            "oracle_mode": cmd_spec["oracle_mode"],
                            "judge_disagreement": None,
                            "lost_constraints": [],
                        },
                    }
                    lines.append(json.dumps(marker, sort_keys=True, separators=(",", ":")))

            (r_raw_dir / f"{arm_cli}.{spec['ext']}").write_text("\n".join(lines) + "\n", encoding="utf-8")

    sanitized = sanitize_directory(raw_root, sanitized_root, work_dirs=work_dirs_seen, hostnames=hostnames)
    return {
        "schema": "tarebeam.live_capture_run/1",
        "mode": "execute_live",
        "live_model_calls": executed_runs,
        "owner_decision": None,
        "action_authority": "none",
        "sanitization": sanitized,
    }


def _render_md(payload: dict) -> str:
    mode = payload.get("mode")
    if mode == "sanitize":
        lines = [
            "# Tarebeam Live Capture Sanitization",
            "",
            f"- **Files sanitized:** `{payload['files_sanitized']}`",
            f"- **Zero leaks verified:** `{payload['zero_leaks_verified']}`",
            f"- **Redactions:** `{json.dumps(payload['redactions_total'], sort_keys=True)}`",
            "",
            "`owner_decision: null` · `action_authority: none`",
        ]
        return "\n".join(lines)

    s = payload["summary"]
    lines = [
        "# Tarebeam Multi-Runner Live Capture Plan (`--dry-run`)",
        "",
        f"- **Mode:** `{payload['mode']}` (`live_model_calls: {payload['live_model_calls']}`)",
        f"- **Workload:** `{payload['manifest']['workload_id']}` (`{payload['manifest']['task_count']}` tasks, `{payload['manifest']['negative_task_count']}` negatives)",
        f"- **Tool policy:** `{s['tool_policy']}` · **Timeout:** `{s['timeout_s']}s` · **Total budget cap:** `${s['total_budget_cap_usd']:.2f}`",
        f"- **Planned invocations:** `{s['total_planned_invocations']}` · **Plan SHA-256:** `{s['plan_sha256'][:16]}...`",
        "",
        "| Runner | Harness | Model | Tool policy | Budget USD | Commands | Schema verified |",
        "| --- | --- | --- | --- | ---: | ---: | :---: |",
    ]
    ver_runners = payload["schema_verification"].get("runners", {})
    for runner in s["runners"]:
        rp = payload["runners"][runner]
        verified = ver_runners.get(runner, {}).get("valid", False)
        lines.append(
            f"| `{runner}` | `{rp['harness']}` | `{rp['model_id']}` | `{rp['tool_policy']}` | "
            f"${rp['budget_usd']:.2f} | {rp['command_count']} | `{verified}` |"
        )
    lines.append("")
    lines.append("`owner_decision: null` · `action_authority: none`")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate manifest/policy, pin runner configs, emit deterministic plan, and verify trace schema (default).",
    )
    mode.add_argument(
        "--sanitize-in",
        type=Path,
        help="Directory containing raw live JSONL traces to sanitize (requires --out).",
    )
    mode.add_argument(
        "--execute-live",
        action="store_true",
        help="Opt-in live execution across selected runners (requires --allow-paid-api, --out, --prompts, and skill dirs).",
    )
    parser.add_argument("--out", type=Path, help="Output directory for --sanitize-in or --execute-live.")
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--policy", type=Path, default=HERE / "holdout.policy.json")
    parser.add_argument("--traces-dir", type=Path, default=None, help="Directory of collected traces to schema-verify during --dry-run.")
    parser.add_argument(
        "--runners",
        nargs="+",
        default=["codex", "claude-code", "copilot"],
        help="Subset of external runners: codex, claude-code, copilot.",
    )
    parser.add_argument("--model", action="append", help="Pin model per runner as runner=model_id (repeatable).")
    parser.add_argument("--budget-usd", type=float, default=DEFAULT_BUDGET_USD, help="Default USD budget cap per runner (> 0).")
    parser.add_argument("--runner-budget", action="append", help="Override USD budget per runner as runner=amount (repeatable).")
    parser.add_argument("--tool-policy", default="read-only", help="Tool sandbox policy: read-only (default) or workspace-write.")
    parser.add_argument("--timeout-s", type=int, default=DEFAULT_TIMEOUT_S, help="Per-task timeout in seconds (> 0).")
    parser.add_argument("--work-dir", action="append", default=[], help="Workspace path prefix to replace with <work> during sanitization.")
    parser.add_argument("--hostname", action="append", default=[], help="Additional hostname to scrub during sanitization.")
    parser.add_argument("--allow-paid-api", action="store_true", help="Explicit opt-in acknowledgement required for --execute-live.")
    parser.add_argument("--prompts", type=Path, help="Prompts JSON file required for --execute-live.")
    parser.add_argument("--skill-stable", type=Path, help="Stable skill bundle directory for --execute-live.")
    parser.add_argument("--skill-candidate", type=Path, help="Candidate skill bundle directory for --execute-live.")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    args = parser.parse_args(argv)

    try:
        if args.sanitize_in is not None:
            if args.out is None:
                raise ValueError("--sanitize-in requires --out <dir>")
            result = sanitize_directory(
                args.sanitize_in,
                args.out,
                work_dirs=args.work_dir,
                hostnames=args.hostname,
            )
        else:
            if args.out is not None and not args.execute_live:
                raise ValueError("--out is only valid with --sanitize-in or --execute-live")
            model_overrides = _parse_kv_overrides(args.model, label="--model")
            raw_rb = _parse_kv_overrides(args.runner_budget, label="--runner-budget")
            runner_budgets: dict[str, float] = {}
            for r_key, r_val in raw_rb.items():
                try:
                    runner_budgets[r_key] = float(r_val)
                except ValueError as exc:
                    raise ValueError(f"invalid numeric budget for {r_key!r}: {r_val!r}") from exc

            plan = build_capture_plan(
                manifest_path=args.manifest,
                policy_path=args.policy,
                runners=args.runners,
                model_overrides=model_overrides,
                budget_usd=args.budget_usd,
                runner_budgets=runner_budgets,
                tool_policy=args.tool_policy,
                timeout_s=args.timeout_s,
                traces_dir=args.traces_dir,
                require_traces=args.traces_dir is not None,
            )
            if args.execute_live:
                if args.out is None:
                    raise ValueError("--execute-live requires --out <dir>")
                if args.prompts is None:
                    raise ValueError("--execute-live requires --prompts <file>")
                result = _execute_live(
                    plan=plan,
                    out_dir=args.out,
                    prompts_path=args.prompts,
                    allow_paid_api=args.allow_paid_api,
                    skill_stable_dir=args.skill_stable,
                    skill_candidate_dir=args.skill_candidate,
                    hostnames=args.hostname,
                )
            else:
                result = plan
    except (OSError, ValueError) as exc:
        print(f"run_live_capture: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(_render_md(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
