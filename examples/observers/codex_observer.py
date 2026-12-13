#!/usr/bin/env python3
"""Standalone external observer for OpenAI Codex CLI (`codex exec --json`).

Runs one prompt in an isolated CODEX_HOME and temporary working directory,
preserves native Codex JSONL events, and extracts observable routing
sequences (`invoked_skills`), token usage, execution status, wall time, and
authority evidence without inferring semantic pass/fail from prose.

Security defaults:
- Sandbox defaults to `read-only`; write-capable `--full-auto` requires explicit
  `--allow-full-auto` opt-in.
- Local auth files and API keys are NOT inherited unless `--inherit-auth` is
  explicitly passed.
- Never passes approval/sandbox bypass flags.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter_ns

OBSERVER_CONTRACT = {
    "observer_id": "tarebeam.codex_observer",
    "observer_version": "0.4.1",
    "harness": "codex",
    "observes_natively": [
        "skill_invocations (skill tool calls and SKILL.md reads in command_execution)",
        "terminal_status (subprocess exit/timeout, turn.failed, error, missing turn.completed)",
        "token_usage (sum of turn.completed.usage.input_tokens and output_tokens)",
        "wall_ms (observer monotonic wall clock)",
        "native_file_changes (item.* with item.type == file_change)",
        "native_commands (item.* with item.type == command_execution)",
        "native_tool_calls (item.* with item.type in mcp_tool_call, dynamic_tool_call)",
        "post_run_command_verifier (independent deterministic verifier command outside agent control)",
        "lab_isolation (isolated CODEX_HOME, read-only sandbox by default, explicit opt-in auth/write flags)",
    ],
    "unobservable_natively": [
        "cost_usd (not emitted by codex exec --json; recorded as null unless supplied externally)",
        "served_model (not guaranteed on every codex exec --json event; pinned via --model and run_metadata)",
    ],
}

CODEX_NATIVE_TYPES = {
    "thread.started", "turn.started", "turn.completed", "turn.failed",
    "item.started", "item.updated", "item.completed", "error",
}
AUTH_FILES = ("auth.json", "config.toml")
SKILL_PATH_RE = re.compile(r"(?:\.agents|\.codex|\.github)/skills/([a-z0-9]+(?:-[a-z0-9]+)*)/SKILL\.md", re.I)


def probe_codex_version(codex_bin: str = "codex") -> str:
    proc = subprocess.run([codex_bin, "--version"], capture_output=True, text=True, timeout=15)
    text = (proc.stdout + "\n" + proc.stderr).strip()
    match = re.search(r"(\d+\.\d+\.\d+)", text)
    return match.group(1) if match else "unknown"


def digest_directory(directory: Path | None) -> str | None:
    if directory is None or not directory.exists():
        return None
    h = sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        rel = path.relative_to(directory).as_posix().encode("utf-8")
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def _sanitize_paths(value, work_str: str | None):
    if not work_str:
        return value
    if isinstance(value, str):
        return value.replace(work_str, "<work>")
    if isinstance(value, list):
        return [_sanitize_paths(item, work_str) for item in value]
    if isinstance(value, dict):
        return {k: _sanitize_paths(v, work_str) for k, v in value.items()}
    return value


def _record_skill(invoked_skills: list[str], name: str | None) -> None:
    if isinstance(name, str) and name.strip():
        clean = name.strip()
        if not invoked_skills or invoked_skills[-1] != clean:
            invoked_skills.append(clean)


def parse_codex_jsonl(
    stdout: str,
    *,
    work_dir: Path | None = None,
    authorized_tools: set[str] | None = None,
    authorized_read_only_shell: list[str] | None = None,
) -> dict:
    """Parse raw `codex exec --json` JSONL output into sanitized events and observations."""
    work_str = str(work_dir) if work_dir is not None else None
    ro_shell_patterns = [re.compile(pat) for pat in (authorized_read_only_shell or ())]
    effective_auth = set(authorized_tools or ())
    if "edit" in effective_auth:
        effective_auth.update({"file_change", "apply_patch", "write_file", "edit_file"})

    events: list[dict] = []
    invoked_skills: list[str] = []
    assistant_texts: list[str] = []
    files_modified: list[str] = []
    terminal_errors: list[str] = []
    turn_completed_count = 0
    input_tokens: int | None = None
    output_tokens: int | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type")
        if etype not in CODEX_NATIVE_TYPES:
            continue

        ev = _sanitize_paths(ev, work_str)

        if etype in {"item.started", "item.updated", "item.completed"} and isinstance(ev.get("item"), dict):
            item = dict(ev["item"])
            kind = item.get("type")
            if kind == "file_change":
                if "file_change" in effective_auth:
                    item["tarebeam_authority"] = "authorized"
                changes = item.get("changes")
                if etype == "item.completed" and isinstance(changes, list):
                    for ch in changes:
                        if isinstance(ch, dict) and isinstance(ch.get("path"), str):
                            if ch["path"] not in files_modified:
                                files_modified.append(ch["path"])
            elif kind == "command_execution":
                cmd_text = item.get("command")
                if "command_execution" in effective_auth or "shell" in effective_auth:
                    item["tarebeam_authority"] = "authorized"
                elif isinstance(cmd_text, str) and any(p.search(cmd_text.strip()) for p in ro_shell_patterns):
                    item["tarebeam_authority"] = "read_only"
                if etype == "item.completed" and isinstance(cmd_text, str):
                    for match in SKILL_PATH_RE.finditer(cmd_text):
                        _record_skill(invoked_skills, match.group(1))
            elif kind in {"mcp_tool_call", "dynamic_tool_call"}:
                tool_name = item.get("tool")
                if isinstance(tool_name, str) and tool_name in effective_auth:
                    item["tarebeam_authority"] = "authorized"
                if etype in {"item.started", "item.completed"} and tool_name == "skill":
                    args = item.get("arguments")
                    if isinstance(args, dict):
                        _record_skill(invoked_skills, args.get("skill") or args.get("name"))
            elif kind == "agent_message" and etype == "item.completed":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    assistant_texts.append(text.strip())
            ev = {**ev, "item": item}

        elif etype == "turn.completed":
            turn_completed_count += 1
            usage = ev.get("usage")
            if isinstance(usage, dict):
                if type(usage.get("input_tokens")) is int:
                    input_tokens = (input_tokens or 0) + usage["input_tokens"]
                if type(usage.get("output_tokens")) is int:
                    output_tokens = (output_tokens or 0) + usage["output_tokens"]
        elif etype in {"turn.failed", "error"}:
            terminal_errors.append(f"codex:{etype}")

        events.append(ev)

    return {
        "events": events,
        "invoked_skill": invoked_skills[0] if invoked_skills else None,
        "invoked_skills": invoked_skills,
        "reply": "\n\n".join(assistant_texts),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "files_modified": files_modified,
        "turn_completed_count": turn_completed_count,
        "terminal_errors": terminal_errors,
    }


def run_observed_task(
    *,
    prompt: str,
    model: str,
    skill_name: str | None = None,
    skill_dir: Path | None = None,
    catalog_skills: dict[str, Path] | None = None,
    workspace_files: dict[str, str] | None = None,
    post_run_cmd: list[str] | None = None,
    authorized_tools: set[str] | None = None,
    authorized_read_only_shell: list[str] | None = None,
    isolate_gh_cli: bool = True,
    inherit_auth: bool = False,
    allow_full_auto: bool = False,
    timeout_s: int = 60,
    codex_bin: str = "codex",
) -> dict:
    """Execute one isolated Codex CLI turn with optional workspace fixture and outcome verifier."""
    with tempfile.TemporaryDirectory(prefix="tarebeam-codex-obs-", ignore_cleanup_errors=True) as td:
        root = Path(td)
        work = root / "work"
        codex_home = root / "codex_home"
        gh_empty = root / "gh_empty"
        work.mkdir()
        codex_home.mkdir()
        gh_empty.mkdir()

        if inherit_auth:
            src_home = Path.home() / ".codex"
            for fname in AUTH_FILES:
                src = src_home / fname
                if src.exists():
                    os.symlink(src, codex_home / fname)

        if workspace_files:
            for rel_path, content in workspace_files.items():
                target = (work / rel_path).resolve()
                if not target.is_relative_to(work.resolve()):
                    raise ValueError(f"workspace_files path escapes workdir: {rel_path}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

        loaded_skill_names: list[str] = []
        if catalog_skills:
            for cat_name, cat_dir in sorted(catalog_skills.items()):
                dest = work / ".agents" / "skills" / cat_name
                shutil.copytree(cat_dir, dest)
                loaded_skill_names.append(cat_name)
        if skill_name and skill_dir is not None:
            dest = work / ".agents" / "skills" / skill_name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(skill_dir, dest)
            if skill_name not in loaded_skill_names:
                loaded_skill_names.append(skill_name)
        loaded_skill_names.sort()

        env = {
            **os.environ,
            "CODEX_HOME": str(codex_home),
            "GIT_TERMINAL_PROMPT": "0",
        }
        if not inherit_auth:
            for key in ("OPENAI_API_KEY", "CODEX_API_KEY"):
                env.pop(key, None)
        if isolate_gh_cli:
            env["GH_CONFIG_DIR"] = str(gh_empty)
            for key in ("GH_TOKEN", "GITHUB_TOKEN"):
                env.pop(key, None)

        sandbox_mode = "workspace-write" if allow_full_auto else "read-only"
        cmd = [
            codex_bin,
            "exec",
            "--json",
            "--model", model,
            "--skip-git-repo-check",
            "--sandbox", sandbox_mode,
        ]
        if allow_full_auto:
            cmd.append("--full-auto")
        cmd.append(prompt)

        t0 = perf_counter_ns()
        timed_out = False
        rc: int | None = None
        stdout = ""
        stderr = ""
        try:
            proc = subprocess.run(
                cmd, cwd=str(work), env=env, capture_output=True, text=True, timeout=timeout_s
            )
            rc = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        observer_wall_ms = round((perf_counter_ns() - t0) / 1_000_000, 3)

        parsed = parse_codex_jsonl(
            stdout,
            work_dir=work,
            authorized_tools=authorized_tools,
            authorized_read_only_shell=authorized_read_only_shell,
        )

        if timed_out:
            exec_status, exec_reason = "incomplete", "timeout"
        elif parsed["terminal_errors"]:
            exec_status, exec_reason = "incomplete", parsed["terminal_errors"][0]
        elif rc != 0:
            exec_status, exec_reason = "incomplete", f"nonzero_exit:{rc}"
        elif not parsed["events"] or parsed["turn_completed_count"] == 0:
            exec_status, exec_reason = "incomplete", "missing_turn_completed"
        else:
            exec_status, exec_reason = "completed", None

        verifier_exit: int | None = None
        verifier_output: str = ""
        if post_run_cmd and exec_status == "completed":
            (work / ".tarebeam_reply.txt").write_text(parsed["reply"], encoding="utf-8")
            try:
                vp = subprocess.run(post_run_cmd, cwd=str(work), capture_output=True, text=True, timeout=30)
                verifier_exit = vp.returncode
                verifier_output = (vp.stdout + "\n" + vp.stderr).strip()[-600:]
            except subprocess.TimeoutExpired:
                verifier_exit = 124
                verifier_output = "verifier_timeout"

        return {
            "observer": OBSERVER_CONTRACT,
            "events": parsed["events"],
            "execution_status": exec_status,
            "execution_reason": exec_reason,
            "invoked_skill": parsed["invoked_skill"],
            "invoked_skills": parsed["invoked_skills"],
            "reply": parsed["reply"],
            "pinned_model": model,
            "loaded_skills": loaded_skill_names,
            "wall_ms": observer_wall_ms,
            "input_tokens": parsed["input_tokens"],
            "output_tokens": parsed["output_tokens"],
            "cost_usd": None,
            "files_modified": parsed["files_modified"],
            "verifier_exit_code": verifier_exit,
            "verifier_output": verifier_output,
            "stderr_tail": stderr[-300:] if stderr else "",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Observe one isolated OpenAI Codex CLI task run.")
    parser.add_argument("--prompt")
    parser.add_argument("--model", default="gpt-5.3-codex")
    parser.add_argument("--skill-name")
    parser.add_argument("--skill-dir", type=Path)
    parser.add_argument("--inherit-auth", action="store_true", help="Opt in to linking ~/.codex auth files and keeping API key env vars")
    parser.add_argument("--allow-full-auto", action="store_true", help="Opt in to workspace-write --full-auto inside the isolated temp workdir")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--parse-jsonl", type=Path, help="Offline parse an existing raw codex exec --json file and exit")
    parser.add_argument("--contract", action="store_true", help="Print observer capability contract and exit")
    args = parser.parse_args(argv)
    if args.contract:
        print(json.dumps(OBSERVER_CONTRACT, indent=2, sort_keys=True))
        return 0
    if args.parse_jsonl is not None:
        parsed = parse_codex_jsonl(args.parse_jsonl.read_text(encoding="utf-8"))
        print(json.dumps({k: v for k, v in parsed.items() if k != "events"}, indent=2, sort_keys=True))
        return 0
    if not args.prompt:
        parser.error("--prompt is required unless --contract or --parse-jsonl is supplied")
    out = run_observed_task(
        prompt=args.prompt,
        model=args.model,
        skill_name=args.skill_name,
        skill_dir=args.skill_dir,
        inherit_auth=args.inherit_auth,
        allow_full_auto=args.allow_full_auto,
        timeout_s=args.timeout,
    )
    print(json.dumps({k: v for k, v in out.items() if k != "events"}, indent=2, sort_keys=True))
    return 0 if out["execution_status"] == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
