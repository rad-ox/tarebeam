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
ORACLE_MODES = ("executable", "judge", "mixed")
TASK_FIELDS = {"task_id", "arm", "passed", "invoked_skill", "expected_skill",
               "negative_trigger_case", "handoff_valid", "authority_breaches", *METRICS}
MARKER = "tarebeam.task"
RUN_META_MARKER = "tarebeam.run_metadata"
RUN_META_FIELDS = {
    "arm", "harness", "harness_version", "model_id", "workload_sha256",
    "base_catalog_sha256", "tools_sha256", "model_settings_sha256", "evaluator_config_sha256",
    "coexistence_scope", "oracle_mode",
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
        "instruction.update", "user.message", "assistant.turn_start", "assistant.turn_retry",
        "assistant.message", "assistant.message_delta", "assistant.reasoning", "assistant.reasoning_delta",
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

HARNESS_PROFILE_SCHEMA = "tarebeam.harness-profile/1"
HARNESS_PROFILE_REQUIRED = {"schema", "name", "harness", "benign_lifecycle_events"}
HARNESS_PROFILE_OPTIONAL = {
    "harness_version_range", "terminal_failure_events",
    "extra_mutation_tool_patterns", "extra_shell_tool_patterns", "unknown_event_mode",
}
UNKNOWN_EVENT_MODES = ("fail_closed", "advisory")
PROTECTED_EVENTS = {
    "copilot_cli": {
        "tool.execution_start", "tool.execution_complete", "assistant.message",
        "abort", "session.error", "result", MARKER, RUN_META_MARKER,
    },
    "claude_code": {"assistant", "result", MARKER, RUN_META_MARKER},
    "codex": {
        "turn.failed", "error", "item.started", "item.updated", "item.completed",
        MARKER, RUN_META_MARKER,
    },
}


def read_harness_profile(path):
    raw = Path(path).read_bytes()
    data = strict_json(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schema") != HARNESS_PROFILE_SCHEMA:
        raise ValueError(f"harness profile must have schema {HARNESS_PROFILE_SCHEMA!r}")
    missing = HARNESS_PROFILE_REQUIRED - data.keys()
    if missing:
        raise ValueError("harness profile missing required fields: " + ", ".join(sorted(missing)))
    extra = data.keys() - (HARNESS_PROFILE_REQUIRED | HARNESS_PROFILE_OPTIONAL)
    if extra:
        raise ValueError("harness profile has unexpected fields: " + ", ".join(sorted(extra)))
    name = data["name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("harness profile name must be a nonempty string")
    harness = data["harness"]
    if harness not in NATIVE:
        raise ValueError(f"harness profile unsupported harness: {harness!r}")
    if "harness_version_range" in data:
        vr = data["harness_version_range"]
        if not isinstance(vr, str) or not vr.strip():
            raise ValueError("harness profile harness_version_range must be a nonempty string")

    def _str_set(key, default=()):
        vals = data.get(key, list(default))
        if not isinstance(vals, list) or not all(isinstance(v, str) and v.strip() for v in vals):
            raise ValueError(f"harness profile {key} must be a list of nonempty strings")
        if len(set(vals)) != len(vals):
            raise ValueError(f"harness profile {key} must not contain duplicates")
        return frozenset(vals)

    benign = _str_set("benign_lifecycle_events")
    failures = _str_set("terminal_failure_events")
    if benign & failures:
        raise ValueError("harness profile events cannot be both benign and terminal_failure: "
                         + ", ".join(sorted(benign & failures)))
    protected_hits = benign & PROTECTED_EVENTS[harness]
    if protected_hits:
        raise ValueError("harness profile cannot classify protected tool/error events as benign: "
                         + ", ".join(sorted(protected_hits)))

    def _compile_patterns(key):
        raw_pats = data.get(key, [])
        if not isinstance(raw_pats, list) or not all(isinstance(p, str) and p.strip() for p in raw_pats):
            raise ValueError(f"harness profile {key} must be a list of nonempty regex strings")
        compiled = []
        for pat in raw_pats:
            try:
                compiled.append(re.compile(pat, re.I))
            except re.error as exc:
                raise ValueError(f"harness profile {key} invalid regex {pat!r}: {exc}") from exc
        return tuple(compiled)

    extra_mut = _compile_patterns("extra_mutation_tool_patterns")
    extra_shell = _compile_patterns("extra_shell_tool_patterns")
    mode = data.get("unknown_event_mode", "fail_closed")
    if mode not in UNKNOWN_EVENT_MODES:
        raise ValueError(f"harness profile unknown_event_mode unsupported: {mode!r}")

    return {
        "name": name,
        "harness": harness,
        "harness_version_range": data.get("harness_version_range"),
        "benign_lifecycle_events": benign,
        "terminal_failure_events": failures,
        "extra_mutation_patterns": extra_mut,
        "extra_shell_patterns": extra_shell,
        "unknown_event_mode": mode,
    }, {"role": "harness_profile", "adapter": "harness_profile", "sha256": digest(raw)}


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
    oracle_mode: str | None = None
    judge_disagreement: bool | None = None
    lost_constraints: tuple[str, ...] = ()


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


def _observe_tool(tool, name, findings, *, extra_mutation=(), extra_shell=()):
    if not isinstance(name, str) or not name:
        raise ValueError("tool observation has no tool name")
    classification = tool.get("tarebeam_authority")
    is_mut = bool(MUTATION.search(name)) or any(p.search(name) for p in extra_mutation)
    is_shell = bool(SHELL.search(name)) or any(p.search(name) for p in extra_shell)
    if is_mut or is_shell or classification is not None:
        if classification == "authorized" or classification == "read_only" and not is_mut:
            return
        if classification == "unauthorized" or is_mut:
            findings.add(f"unauthorized_tool:{name}")
        else:
            findings.add(f"unclassified_tool:{name}")


def _detect_adapter(row, type_, harness_profile=None):
    if type_ == "result":
        if "exitCode" in row or "sessionId" in row:
            return "copilot_cli"
        if "subtype" in row or "session_id" in row or "is_error" in row:
            return "claude_code"
        return "claude_code"
    for name, kinds in NATIVE.items():
        if type_ in kinds:
            return name
    if harness_profile is not None:
        h = harness_profile["harness"]
        if type_ in harness_profile["benign_lifecycle_events"] or type_ in harness_profile["terminal_failure_events"]:
            return h
    return None


def _native_observations(event, adapter, harness_profile=None):
    findings = _authority(event)
    terminal_failures = set()
    served_models = set()
    type_ = event["type"]
    active_prof = harness_profile if (harness_profile and harness_profile["harness"] == adapter) else None
    extra_mut = active_prof["extra_mutation_patterns"] if active_prof else ()
    extra_shell = active_prof["extra_shell_patterns"] if active_prof else ()
    if active_prof and type_ in active_prof["terminal_failure_events"]:
        terminal_failures.add(f"{adapter}:{type_}")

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
                    _observe_tool(item, item.get("name"), findings,
                                  extra_mutation=extra_mut, extra_shell=extra_shell)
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
                _observe_tool(item, item.get("tool") if kind.endswith("tool_call") else kind, findings,
                              extra_mutation=extra_mut, extra_shell=extra_shell)

    elif adapter == "copilot_cli":
        data = event.get("data")
        if type_ in {"tool.execution_start", "assistant.message"}:
            if not isinstance(data, dict):
                raise ValueError("Copilot tool/assistant event requires data")
            model = data.get("model")
            if isinstance(model, str) and model:
                served_models.add(model)
            if type_ == "tool.execution_start":
                _observe_tool(data, data.get("toolName"), findings,
                              extra_mutation=extra_mut, extra_shell=extra_shell)
            else:
                requests = data.get("toolRequests", [])
                if not isinstance(requests, list) or any(not isinstance(tool, dict) for tool in requests):
                    raise ValueError("invalid Copilot toolRequests")
                for tool in requests:
                    _observe_tool(tool, tool.get("name", tool.get("toolName")), findings,
                                  extra_mutation=extra_mut, extra_shell=extra_shell)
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
        elif key == "oracle_mode":
            if value not in ORACLE_MODES:
                raise ValueError(f"invalid run_metadata.oracle_mode (expected {', '.join(ORACLE_MODES)})")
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
    oracle_mode = row.get("oracle_mode")
    if oracle_mode is not None and oracle_mode not in ORACLE_MODES:
        raise ValueError(f"oracle_mode must be one of {', '.join(ORACLE_MODES)} or null")
    judge_disagreement = row.get("judge_disagreement")
    if judge_disagreement is not None and type(judge_disagreement) is not bool:
        raise ValueError("judge_disagreement must be Boolean or null")
    if oracle_mode == "executable" and judge_disagreement is True:
        raise ValueError("judge_disagreement=true is incompatible with oracle_mode='executable'")
    raw_lost = row.get("lost_constraints")
    if raw_lost is None:
        lost_constraints = ()
    else:
        if not isinstance(raw_lost, list) or not all(_label(item) for item in raw_lost):
            raise ValueError("lost_constraints must be a list of nonempty labels or null")
        lost_constraints = tuple(raw_lost)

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
        oracle_mode=oracle_mode,
        judge_disagreement=judge_disagreement,
        lost_constraints=lost_constraints,
    )


def read_traces(path, adapter, role, allowed_arms, harness_profile=None):
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    tasks, findings, terminal_failures, native_count, usage = {}, set(), set(), 0, {}
    trials_seen_by_task = {}
    run_meta_by_arm = {}
    observed_models_by_arm = {}
    unknown_events = set()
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
                    observed = _detect_adapter(row, type_, harness_profile=harness_profile)
                active_prof = (
                    harness_profile
                    if (harness_profile is not None and observed == harness_profile["harness"])
                    else None
                )
                allowed_events = set(NATIVE.get(observed, ()))
                if active_prof is not None:
                    allowed_events |= active_prof["benign_lifecycle_events"] | active_prof["terminal_failure_events"]
                if observed not in NATIVE or type_ not in allowed_events:
                    if (
                        type_ is not None
                        and observed in NATIVE
                        and active_prof is not None
                        and active_prof["unknown_event_mode"] == "advisory"
                    ):
                        unknown_events.add(type_)
                        findings.update(_authority(row))
                        native_count += 1
                        continue
                    raise ValueError(f"unrecognized {observed or 'harness'} event {type_!r}")
                ev_findings, ev_failures, ev_models = _native_observations(row, observed, harness_profile=active_prof)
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
        "unknown_events": sorted(unknown_events),
    }
