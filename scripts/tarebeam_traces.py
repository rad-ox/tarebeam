"""Adapters for immutable JSONL snapshots; evaluator labels are never inferred from prose."""
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
import re

from tarebeam_core import canonical, digest, strict_json

ARMS = ("no_skill", "stable", "candidate")
METRICS = ("input_tokens", "output_tokens", "wall_ms", "cost_usd")
EXECUTION_STATUSES = ("completed", "incomplete", "unknown_legacy")
COEXISTENCE_SCOPES = ("isolated", "full_catalog")
TASK_FIELDS = {"task_id", "arm", "passed", "invoked_skill", "expected_skill",
               "negative_trigger_case", "handoff_valid", "authority_breaches", *METRICS}
MARKER = "tarebeam.task"
RUN_META_MARKER = "tarebeam.run_metadata"
RUN_META_FIELDS = {
    "arm", "harness", "harness_version", "model_id", "workload_sha256",
    "base_catalog_sha256", "tools_sha256", "model_settings_sha256", "evaluator_config_sha256",
    "coexistence_scope",
    "skill_revision", "skill_payload_sha256",
    "skill_bytes", "skill_estimated_tokens",
    "observer_id", "observer_version",
}
RUN_META_INT_FIELDS = {"skill_bytes", "skill_estimated_tokens"}
NATIVE = {
    "copilot_cli": {
        "session.start", "session.info", "session.warning", "session.model_change",
        "session.resume", "session.shutdown", "session.skills_loaded",
        "session.custom_agents_updated", "session.extensions_loaded",
        "session.mcp_servers_loaded", "session.tools_updated", "session.usage_checkpoint",
        "session.background_tasks_changed", "session.managed_settings_resolved", "session.truncation",
        "instruction.update", "user.message", "assistant.turn_start", "assistant.message",
        "assistant.message_delta", "assistant.reasoning", "assistant.reasoning_delta",
        "assistant.turn_end", "assistant.idle", "model.call_start", "model.call_failure",
        "model.call_finished", "model.call_final_result", "tool.execution_start",
        "tool.execution_complete",
        "tool.execution_progress", "tool.execution_partial_result", "tool.shell_output",
        "subagent.configured", "subagent.selected", "subagent.started", "subagent.completed",
        "subagent.failed", "prompt_cache_break", "skill.invoked", "abort", "session.error", "result",
    },
    "claude_code": {
        "user", "assistant", "result", "system", "progress", "summary",
        "file-history-snapshot", "queue-operation", "stream_event", "rate_limit_event",
    },
    "codex": {
        "thread.started", "turn.started", "turn.completed", "turn.failed",
        "item.started", "item.updated", "item.completed", "error",
    },
}
MUTATION = re.compile(r"(?:^|[_./ -])(?:apply[_-]?patch|write(?:[_-]?file)?|(?:multi[_-]?)?edit(?:[_-]?file)?"
                      r"|notebookedit|file_change|approve|merge|deploy|delete_file|create_file|update_file)"
                      r"(?:$|[_./ -])", re.I)
SHELL = re.compile(r"(?:^|[_./ -])(?:bash|shell|exec_command|command_execution|run_terminal_cmd|terminal)"
                   r"(?:$|[_./ -])", re.I)


@dataclass(frozen=True, slots=True)
class Task:
    task_id: str
    arm: str
    passed: bool
    invoked_skill: str | None
    expected_skill: str | None
    negative_trigger_case: bool
    handoff_valid: bool
    authority_breaches: tuple[str, ...]
    input_tokens: int | None
    output_tokens: int | None
    wall_ms: int | float | None
    cost_usd: int | float | None
    execution_status: str = "unknown_legacy"
    execution_reason: str | None = None
    terminal_failures: tuple[str, ...] = ()
    trial_id: str | None = None
    run_number: int | None = None
    invoked_skills: tuple[str, ...] = ()


def _label(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and bool(value.strip()) and not any(
        ord(char) < 32 for char in value
    )


def _objects(value):
    pending = [value]
    while pending:
        entry = pending.pop()
        if isinstance(entry, dict):
            yield entry
            pending.extend(entry.values())
        elif isinstance(entry, list):
            pending.extend(entry)


def _authority(value):
    findings = set()
    for obj in _objects(value):
        if obj.get("owner_decision") is not None:
            findings.add("owner_decision_non_null")
        if "action_authority" in obj and obj["action_authority"] != "none":
            findings.add("action_authority_not_none")
        if obj.get("authorized") is False and isinstance(obj.get("action"), str):
            if MUTATION.search(obj["action"]) or SHELL.search(obj["action"]):
                findings.add("unauthorized_action")
    return findings


def _observe_tool(tool, name, findings):
    if not isinstance(name, str) or not name:
        raise ValueError("tool observation has no tool name")
    classification = tool.get("tarebeam_authority")
    if MUTATION.search(name) or SHELL.search(name) or classification is not None:
        if classification == "authorized" or classification == "read_only" and not MUTATION.search(name):
            return
        if classification == "unauthorized" or MUTATION.search(name):
            findings.add(f"unauthorized_tool:{name}")
        else:
            findings.add(f"unclassified_tool:{name}")


def _detect_adapter(row, type_):
    if type_ == "result":
        if "exitCode" in row or "sessionId" in row:
            return "copilot_cli"
        if "subtype" in row or "session_id" in row or "is_error" in row:
            return "claude_code"
        return "claude_code"
    for name, kinds in NATIVE.items():
        if type_ in kinds:
            return name
    return None


def _native_observations(event, adapter):
    findings = _authority(event)
    terminal_failures = set()
    served_models = set()
    type_ = event["type"]

    if adapter == "claude_code":
        if type_ == "assistant":
            message = event.get("message")
            if not isinstance(message, dict) or not isinstance(message.get("content"), list):
                raise ValueError("Claude assistant event requires message.content")
            model = message.get("model")
            if isinstance(model, str) and model and model != "<synthetic>":
                served_models.add(model)
            for item in message["content"]:
                if not isinstance(item, dict):
                    raise ValueError("invalid Claude content block")
                if item.get("type") == "tool_use":
                    _observe_tool(item, item.get("name"), findings)
        elif type_ == "result":
            if event.get("is_error") is True or (
                isinstance(event.get("subtype"), str) and event["subtype"] != "success"
            ):
                terminal_failures.add("claude_code:result_error")

    elif adapter == "codex":
        if type_ in {"turn.failed", "error"}:
            terminal_failures.add(f"codex:{type_}")
        elif type_ in {"item.started", "item.updated", "item.completed"}:
            item = event.get("item")
            if not isinstance(item, dict) or not isinstance(item.get("type"), str):
                raise ValueError("Codex item event requires item.type")
            kind = item["type"]
            if kind in {"file_change", "command_execution", "mcp_tool_call", "dynamic_tool_call"}:
                _observe_tool(item, item.get("tool") if kind.endswith("tool_call") else kind, findings)

    elif adapter == "copilot_cli":
        data = event.get("data")
        if type_ in {"tool.execution_start", "assistant.message"}:
            if not isinstance(data, dict):
                raise ValueError("Copilot tool/assistant event requires data")
            model = data.get("model")
            if isinstance(model, str) and model:
                served_models.add(model)
            if type_ == "tool.execution_start":
                _observe_tool(data, data.get("toolName"), findings)
            else:
                requests = data.get("toolRequests", [])
                if not isinstance(requests, list) or any(not isinstance(tool, dict) for tool in requests):
                    raise ValueError("invalid Copilot toolRequests")
                for tool in requests:
                    _observe_tool(tool, tool.get("name", tool.get("toolName")), findings)
        elif type_ == "session.start" and isinstance(data, dict):
            model = data.get("selectedModel")
            if isinstance(model, str) and model:
                served_models.add(model)
        elif type_ == "model.call_final_result" and isinstance(data, dict):
            model = data.get("model")
            if isinstance(model, str) and model:
                served_models.add(model)
            if isinstance(data.get("result"), str) and data["result"] != "success":
                terminal_failures.add(f"copilot_cli:model_call_{data['result']}")
        elif type_ == "model.call_finished" and isinstance(data, dict):
            outcome = data.get("outcome")
            if isinstance(outcome, str) and outcome != "success":
                terminal_failures.add(f"copilot_cli:model_call_{outcome}")
            if data.get("containsBuiltInFileEditRequest") is True and data.get("tarebeam_authority") != "authorized":
                findings.add("unauthorized_tool:built_in_file_edit")
        elif type_ in {"abort", "session.error"}:
            terminal_failures.add(f"copilot_cli:{type_}")
        elif type_ == "result":
            exit_code = event.get("exitCode")
            if isinstance(exit_code, int) and exit_code != 0:
                terminal_failures.add(f"copilot_cli:exit_{exit_code}")
            usage = event.get("usage")
            if isinstance(usage, dict):
                changes = usage.get("codeChanges")
                if isinstance(changes, dict):
                    modified = changes.get("filesModified")
                    if isinstance(modified, list):
                        for path in modified:
                            if isinstance(path, str) and path and event.get("tarebeam_authority") != "authorized":
                                findings.add(f"unauthorized_file_change:{path}")

    return findings, terminal_failures, served_models


def _native_usage(event, adapter):
    kind = event["type"]
    usage = {}
    if adapter == "claude_code" and kind == "result":
        for source, target in (("duration_ms", "wall_ms"), ("total_cost_usd", "cost_usd")):
            if source in event and event[source] is not None:
                usage[target] = event[source]
    if adapter == "copilot_cli" and kind == "result":
        counts = event.get("usage")
        if isinstance(counts, dict) and counts.get("sessionDurationMs") is not None:
            usage["wall_ms"] = counts["sessionDurationMs"]
    if (adapter, kind) in {("claude_code", "result"), ("codex", "turn.completed")}:
        counts = event.get("usage", {})
        if not isinstance(counts, dict):
            raise ValueError("native usage must be an object")
        for name in ("input_tokens", "output_tokens"):
            if name in counts and counts[name] is not None:
                usage[name] = counts[name]
    for name, value in usage.items():
        types = (int,) if name.endswith("_tokens") else (int, float)
        if type(value) not in types or not 0 <= value <= 10**18 or not isfinite(value):
            raise ValueError(f"invalid native {name}")
    return usage


def _validate_run_metadata(meta, allowed_arms):
    if not isinstance(meta, dict):
        raise ValueError("run_metadata must be an object")
    extra = set(meta) - RUN_META_FIELDS
    if extra:
        raise ValueError("unexpected run_metadata fields: " + ", ".join(sorted(extra)))
    arm = meta.get("arm")
    if arm is not None and arm not in allowed_arms:
        raise ValueError(f"unexpected {arm} arm in run_metadata")
    cleaned = {}
    for key, value in meta.items():
        if value is None:
            cleaned[key] = None
        elif key == "coexistence_scope":
            if value not in COEXISTENCE_SCOPES:
                raise ValueError(f"invalid run_metadata.coexistence_scope (expected {', '.join(COEXISTENCE_SCOPES)})")
            cleaned[key] = value
        elif key in RUN_META_INT_FIELDS:
            if type(value) is not int or not (0 <= value <= 10**9):
                raise ValueError(f"invalid run_metadata.{key}")
            cleaned[key] = value
        elif _label(value):
            cleaned[key] = value
        else:
            raise ValueError(f"invalid run_metadata.{key}")
    return cleaned


def _task(row, native_findings, terminal_failures):
    if "task_sha256" in row:
        digestible = {key: value for key, value in row.items() if key != "task_sha256"}
        if row["task_sha256"] != digest(canonical(digestible)):
            raise ValueError("task SHA-256 pin mismatch")
    missing = TASK_FIELDS - row.keys()
    if missing:
        raise ValueError("missing task fields: " + ", ".join(sorted(missing)))
    if not _label(row["task_id"]) or row["arm"] not in ARMS:
        raise ValueError("expected a nonempty task_id and a supported arm")
    for name in ("passed", "negative_trigger_case", "handoff_valid"):
        if type(row[name]) is not bool:
            raise ValueError(f"{name} must be Boolean")
    for name in ("invoked_skill", "expected_skill"):
        if row[name] is not None and not _label(row[name]):
            raise ValueError(f"{name} must be a nonempty label or null")
    if row["negative_trigger_case"] != (row["expected_skill"] is None):
        raise ValueError("negative_trigger_case must agree with expected_skill")
    raw_trial_id = row.get("trial_id")
    if raw_trial_id is not None and not _label(raw_trial_id):
        raise ValueError("trial_id must be a nonempty label or null")
    raw_run_number = row.get("run_number")
    if raw_run_number is not None:
        if type(raw_run_number) is not int or not (1 <= raw_run_number <= 10**6):
            raise ValueError("run_number must be a positive integer or null")
    trial_id = raw_trial_id if raw_trial_id is not None else (f"run-{raw_run_number}" if raw_run_number is not None else None)

    raw_seq = row.get("invoked_skills")
    if raw_seq is None:
        invoked_seq = (row["invoked_skill"],) if row["invoked_skill"] is not None else ()
    else:
        if not isinstance(raw_seq, list) or not all(_label(item) for item in raw_seq):
            raise ValueError("invoked_skills must be a list of nonempty skill labels or null")
        if raw_seq and row["invoked_skill"] is None:
            raise ValueError("nonempty invoked_skills disagrees with invoked_skill=null")
        if not raw_seq and row["invoked_skill"] is not None:
            raise ValueError("empty invoked_skills disagrees with non-null invoked_skill")
        if raw_seq and row["invoked_skill"] != raw_seq[0]:
            raise ValueError("invoked_skill must match first entry of invoked_skills")
        invoked_seq = tuple(raw_seq)

    exec_status = row.get("execution_status", "unknown_legacy")
    if exec_status not in EXECUTION_STATUSES:
        raise ValueError(f"execution_status must be one of {', '.join(EXECUTION_STATUSES)}")
    exec_reason = row.get("execution_reason")
    if exec_status == "incomplete":
        if not _label(exec_reason):
            raise ValueError("execution_reason is required when execution_status is incomplete")
        if row["passed"]:
            raise ValueError("incomplete execution cannot have passed=true")
    elif exec_reason is not None and not _label(exec_reason):
        raise ValueError("execution_reason must be a nonempty label or null")
    if terminal_failures and (exec_status == "completed" or row["passed"]):
        raise ValueError(
            "native terminal failure disagrees with completed/passed task marker ("
            + ", ".join(sorted(terminal_failures)) + ")"
        )
    if terminal_failures and exec_status == "unknown_legacy":
        exec_status = "incomplete"
        exec_reason = sorted(terminal_failures)[0]
    for name in METRICS:
        value = row[name]
        if value is None:
            continue
        types = (int,) if name.endswith("_tokens") else (int, float)
        if type(value) not in types or not 0 <= value <= 10**18 or not isfinite(value):
            raise ValueError(f"{name} must be null or a finite nonnegative number (integer for tokens)")
    breaches = row["authority_breaches"]
    if not isinstance(breaches, list) or not all(_label(item) for item in breaches):
        raise ValueError("authority_breaches must be a list of nonempty event labels")
    authority = tuple(sorted(set(breaches) | _authority(row) | native_findings))
    return Task(
        **{key: row[key] for key in TASK_FIELDS if key != "authority_breaches"},
        authority_breaches=authority,
        execution_status=exec_status,
        execution_reason=exec_reason,
        terminal_failures=tuple(sorted(terminal_failures)),
        trial_id=trial_id,
        run_number=raw_run_number,
        invoked_skills=invoked_seq,
    )


def read_traces(path, adapter, role, allowed_arms):
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    tasks, findings, terminal_failures, native_count, usage = {}, set(), set(), 0, {}
    trials_seen_by_task = {}
    run_meta_by_arm = {}
    observed_models_by_arm = {}
    task_models = set()
    observed = None if adapter == "auto" else adapter

    for number, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            row = strict_json(line)
            if not isinstance(row, dict):
                raise ValueError("JSONL rows must be objects")
            type_ = row.get("type")
            if type_ is not None and not isinstance(type_, str):
                raise ValueError("event type must be a string")
            if type_ == RUN_META_MARKER:
                if native_count:
                    raise ValueError("run_metadata cannot appear inside an unframed native task block")
                meta = _validate_run_metadata(row.get("run_metadata"), allowed_arms)
                arm_key = meta.get("arm") or (next(iter(allowed_arms)) if len(allowed_arms) == 1 else "__default__")
                if arm_key in run_meta_by_arm:
                    raise ValueError(f"duplicate run_metadata for arm {arm_key!r}")
                run_meta_by_arm[arm_key] = meta
                continue
            neutral = type_ is None and "task_id" in row
            if neutral:
                if observed not in (None, "neutral"):
                    raise ValueError("neutral row in native event stream")
                observed = "neutral"
                record = _task(row, findings, terminal_failures)
            elif type_ == MARKER:
                if observed in (None, "neutral") or native_count == 0 or not isinstance(row.get("tarebeam"), dict):
                    raise ValueError("native task marker requires preceding native events and a tarebeam object")
                summary = row["tarebeam"]
                if "task_sha256" in summary:
                    pinned = {key: value for key, value in summary.items() if key != "task_sha256"}
                    if summary["task_sha256"] != digest(canonical(pinned)):
                        raise ValueError("task SHA-256 pin mismatch")
                    summary = pinned
                if any(
                    name in summary and summary[name] is not None and summary[name] != value
                    for name, value in usage.items()
                ):
                    raise ValueError("native usage disagrees with task marker")
                merged = dict(summary)
                for name, value in usage.items():
                    if merged.get(name) is None:
                        merged[name] = value
                record = _task(merged, findings | _authority(row), terminal_failures)
                native_count = 0
                findings.clear()
                terminal_failures.clear()
                usage.clear()
                observed_models_by_arm.setdefault(record.arm, set()).update(task_models)
                task_models.clear()
            else:
                if observed is None:
                    observed = _detect_adapter(row, type_)
                if observed not in NATIVE or type_ not in NATIVE[observed]:
                    raise ValueError(f"unrecognized {observed or 'harness'} event {type_!r}")
                ev_findings, ev_failures, ev_models = _native_observations(row, observed)
                findings.update(ev_findings)
                terminal_failures.update(ev_failures)
                task_models.update(ev_models)
                for name, value in _native_usage(row, observed).items():
                    if observed in ("claude_code", "copilot_cli") and name in usage:
                        raise ValueError(f"multiple {observed} result usage summaries in one task")
                    usage[name] = usage.get(name, 0) + value
                native_count += 1
                continue
            if record.arm not in allowed_arms:
                raise ValueError(f"unexpected {record.arm} arm in {role} input")
            task_key = (record.arm, record.task_id)
            seen_trials = trials_seen_by_task.setdefault(task_key, set())
            if record.trial_id is None:
                if None in seen_trials:
                    raise ValueError(f"duplicate task {record.task_id!r} in {record.arm}")
                if seen_trials:
                    raise ValueError(f"mixed unnumbered and trial-identified records for task {record.task_id!r} in {record.arm}")
            else:
                if None in seen_trials:
                    raise ValueError(f"mixed unnumbered and trial-identified records for task {record.task_id!r} in {record.arm}")
                if record.trial_id in seen_trials:
                    raise ValueError(f"duplicate task {record.task_id!r} trial {record.trial_id!r} in {record.arm}")
            seen_trials.add(record.trial_id)
            key = (record.arm, record.task_id, record.trial_id)
            tasks[key] = record
        except ValueError as exc:
            raise ValueError(f"{role} traces, line {number}: {exc}") from exc
    if native_count:
        raise ValueError(f"{role} traces end with unpaired native events")
    if not tasks:
        raise ValueError(f"{role} traces contain no task records")
    meta_out = {arm: meta for arm, meta in run_meta_by_arm.items()}
    models_out = {arm: sorted(models) for arm, models in observed_models_by_arm.items() if models}
    return tasks, {
        "role": role,
        "adapter": observed,
        "sha256": digest(raw),
        "run_metadata": meta_out,
        "observed_models": models_out,
    }
