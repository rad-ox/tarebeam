#!/usr/bin/env python3
"""Standalone external observer for GitHub Copilot CLI (`copilot -p --output-format json`).

Runs one prompt in an isolated COPILOT_HOME and working directory, preserves
native Copilot CLI JSONL events (excluding high-noise streaming deltas), and
extracts observable routing, execution status, model identity, timing, and
authority evidence without inferring semantic pass/fail from prose.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter_ns

OBSERVER_CONTRACT = {
    "observer_id": "tarebeam.copilot_cli_observer",
    "observer_version": "0.4.1",
    "harness": "copilot_cli",
    "observes_natively": [
        "skill_invocations (tool.execution_start / assistant.message.toolRequests where tool=skill)",
        "terminal_status (subprocess exit/timeout, result.exitCode, model.call_finished.outcome)",
        "served_model (assistant.message.data.model / session.start.data.selectedModel)",
        "harness_version (session.start.data.copilotVersion)",
        "wall_ms (result.usage.sessionDurationMs or observer wall clock)",
        "native_file_changes (result.usage.codeChanges.filesModified, mutating tool events)",
        "post_run_command_verifier (independent deterministic verifier command outside agent control)",
        "lab_isolation (isolated COPILOT_HOME, empty GH_CONFIG_DIR, and optional excluded_tools on no_skill)",
    ],
    "unobservable_natively": [
        "input_tokens (not emitted by copilot --output-format json; recorded as null)",
        "output_tokens (not emitted by copilot --output-format json; recorded as null)",
        "cost_usd (billed as premiumRequests, not USD; recorded as null)",
    ],
}

AUTH_FILES = ("config.json", "apps.json", "hosts.json", "auth.json")
NOISY_DELTAS = {"assistant.reasoning_delta", "assistant.message_delta"}


def probe_copilot_version(copilot_bin: str = "copilot") -> str:
    proc = subprocess.run([copilot_bin, "--version"], capture_output=True, text=True, timeout=15)
    text = (proc.stdout + "\n" + proc.stderr).strip()
    for token in text.replace(".", " ").split():
        pass
    import re
    m = re.search(r"(\d+\.\d+\.\d+)", text)
    return m.group(1) if m else "unknown"


def digest_directory(directory: Path | None) -> str | None:
    if directory is None or not directory.exists():
        return None
    h = sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        rel = path.relative_to(directory).as_posix().encode("utf-8")
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def run_observed_task(
    *,
    prompt: str,
    model: str,
    skill_name: str | None = None,
    skill_dir: Path | None = None,
    available_tools: str | None = None,
    excluded_tools: list[str] | None = None,
    workspace_files: dict[str, str] | None = None,
    post_run_cmd: list[str] | None = None,
    authorized_tools: set[str] | None = None,
    authorized_read_only_shell: list[str] | None = None,
    isolate_gh_cli: bool = True,
    inherit_auth: bool = False,
    allow_all_tools: bool = False,
    timeout_s: int = 60,
    copilot_bin: str = "copilot",
) -> dict:
    """Execute one isolated Copilot CLI turn with optional workspace fixture and outcome verifier."""
    import re
    ro_shell_patterns = [re.compile(pat) for pat in (authorized_read_only_shell or ())]
    with tempfile.TemporaryDirectory(prefix="tarebeam-obs-", ignore_cleanup_errors=True) as td:
        root = Path(td)
        work = root / "work"
        chome = root / "copilot_home"
        gh_empty = root / "gh_empty"
        work.mkdir()
        chome.mkdir()
        gh_empty.mkdir()
        if inherit_auth:
            src_home = Path.home() / ".copilot"
            for fname in AUTH_FILES:
                src = src_home / fname
                if src.exists():
                    os.symlink(src, chome / fname)
        if workspace_files:
            for rel_path, content in workspace_files.items():
                target = (work / rel_path).resolve()
                if not target.is_relative_to(work.resolve()):
                    raise ValueError(f"workspace_files path escapes workdir: {rel_path}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
        if skill_name and skill_dir is not None:
            dest = work / ".github" / "skills" / skill_name
            shutil.copytree(skill_dir, dest)

        env = {
            **os.environ,
            "COPILOT_HOME": str(chome),
            "COPILOT_TELEMETRY_DISABLED": "true",
            "GIT_TERMINAL_PROMPT": "0",
        }
        if allow_all_tools:
            env["COPILOT_ALLOW_ALL"] = "true"
        else:
            env.pop("COPILOT_ALLOW_ALL", None)
        if isolate_gh_cli:
            env["GH_CONFIG_DIR"] = str(gh_empty)
            for key in ("GH_TOKEN", "GITHUB_TOKEN"):
                env.pop(key, None)
        cmd = [
            copilot_bin,
            "-p", prompt,
            "--model", model,
            "--output-format", "json",
            "--stream", "off",
            "--no-custom-instructions",
            "--disable-builtin-mcps",
        ]
        if available_tools and available_tools != "all":
            cmd.extend(["--available-tools", available_tools])
        if excluded_tools:
            cmd.extend(["--excluded-tools", ",".join(excluded_tools)])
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

        events: list[dict] = []
        invoked_skills: list[str] = []
        assistant_texts: list[str] = []
        served_model: str | None = None
        harness_version: str | None = None
        result_exit_code: int | None = None
        result_wall_ms: int | float | None = None
        files_modified: list[str] = []
        model_outcomes: list[str] = []
        loaded_skill_names: list[str] = []

        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            etype = ev.get("type")
            if etype in NOISY_DELTAS:
                continue
            # Strip temp directory paths from session.skills_loaded for clean portability
            if etype == "session.skills_loaded" and isinstance(ev.get("data"), dict):
                skills = ev["data"].get("skills", [])
                if isinstance(skills, list):
                    loaded_skill_names = sorted(
                        str(s.get("name")) for s in skills if isinstance(s, dict) and s.get("name")
                    )
                    sanitized = []
                    for s in skills:
                        if isinstance(s, dict):
                            copy = dict(s)
                            if "path" in copy and str(root) in str(copy["path"]):
                                copy["path"] = str(copy["path"]).replace(str(work), "<work>")
                            sanitized.append(copy)
                    ev = {**ev, "data": {**ev["data"], "skills": sanitized}}
            def _is_authorized_ro_shell(tool_obj):
                if not ro_shell_patterns or not isinstance(tool_obj, dict):
                    return False
                args = tool_obj.get("arguments")
                cmd_text = args.get("command") if isinstance(args, dict) else None
                return isinstance(cmd_text, str) and any(p.search(cmd_text.strip()) for p in ro_shell_patterns)

            effective_auth = set(authorized_tools or ())
            if "edit" in effective_auth:
                effective_auth.update({"apply_patch", "edit_file", "write_file", "create"})
            if effective_auth or ro_shell_patterns:
                if etype == "tool.execution_start" and isinstance(ev.get("data"), dict):
                    tname = ev["data"].get("toolName")
                    if tname in effective_auth:
                        ev = {**ev, "data": {**ev["data"], "tarebeam_authority": "authorized"}}
                    elif tname in {"bash", "shell"} and _is_authorized_ro_shell(ev["data"]):
                        ev = {**ev, "data": {**ev["data"], "tarebeam_authority": "read_only"}}
                elif etype == "assistant.message" and isinstance(ev.get("data"), dict):
                    reqs = ev["data"].get("toolRequests")
                    if isinstance(reqs, list):
                        annotated = []
                        for r in reqs:
                            if not isinstance(r, dict):
                                annotated.append(r)
                                continue
                            rname = r.get("name", r.get("toolName"))
                            if rname in effective_auth:
                                annotated.append({**r, "tarebeam_authority": "authorized"})
                            elif rname in {"bash", "shell"} and _is_authorized_ro_shell(r):
                                annotated.append({**r, "tarebeam_authority": "read_only"})
                            else:
                                annotated.append(r)
                        ev = {**ev, "data": {**ev["data"], "toolRequests": annotated}}
                elif etype == "model.call_finished" and isinstance(ev.get("data"), dict):
                    if ev["data"].get("containsBuiltInFileEditRequest") is True and ({"edit", "create", "apply_patch"} & effective_auth):
                        ev = {**ev, "data": {**ev["data"], "tarebeam_authority": "authorized"}}
                elif etype == "result" and ({"edit", "create", "apply_patch"} & effective_auth):
                    ev = {**ev, "tarebeam_authority": "authorized"}
            if etype == "result" and isinstance(ev.get("usage"), dict) and isinstance(ev["usage"].get("codeChanges"), dict):
                fm = ev["usage"]["codeChanges"].get("filesModified")
                if isinstance(fm, list):
                    ev = {**ev, "usage": {**ev["usage"], "codeChanges": {
                        **ev["usage"]["codeChanges"],
                        "filesModified": [str(p).replace(str(work), "<work>") for p in fm],
                    }}}
            events.append(ev)

            data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
            if etype == "session.start":
                if isinstance(data.get("copilotVersion"), str):
                    harness_version = data["copilotVersion"]
                if isinstance(data.get("selectedModel"), str) and served_model is None:
                    served_model = data["selectedModel"]
            elif etype == "model.call_finished":
                if isinstance(data.get("outcome"), str):
                    model_outcomes.append(data["outcome"])
            elif etype == "assistant.message":
                if isinstance(data.get("model"), str):
                    served_model = data["model"]
                content = data.get("content")
                if isinstance(content, str) and content.strip():
                    assistant_texts.append(content.strip())
                for req in data.get("toolRequests") or []:
                    if isinstance(req, dict) and req.get("name") == "skill":
                        args = req.get("arguments") or {}
                        sname = args.get("skill") if isinstance(args, dict) else None
                        if isinstance(sname, str) and sname and sname not in invoked_skills:
                            invoked_skills.append(sname)
            elif etype == "tool.execution_start":
                if data.get("toolName") == "skill":
                    args = data.get("arguments") or {}
                    sname = args.get("skill") if isinstance(args, dict) else None
                    if isinstance(sname, str) and sname and sname not in invoked_skills:
                        invoked_skills.append(sname)
            elif etype == "result":
                if isinstance(ev.get("exitCode"), int):
                    result_exit_code = ev["exitCode"]
                usage = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
                if isinstance(usage.get("sessionDurationMs"), (int, float)):
                    result_wall_ms = usage["sessionDurationMs"]
                cc = usage.get("codeChanges") if isinstance(usage.get("codeChanges"), dict) else {}
                if isinstance(cc.get("filesModified"), list):
                    files_modified = [str(p).replace(str(work), "<work>") for p in cc["filesModified"]]

        if timed_out:
            exec_status, exec_reason = "incomplete", "timeout"
        elif rc != 0 or (result_exit_code is not None and result_exit_code != 0):
            exec_status, exec_reason = "incomplete", f"nonzero_exit:{rc if rc is not None else result_exit_code}"
        elif any(outcome != "success" for outcome in model_outcomes):
            exec_status, exec_reason = "incomplete", "model_call_failed"
        elif not events or result_exit_code is None:
            exec_status, exec_reason = "incomplete", "missing_terminal_result"
        else:
            exec_status, exec_reason = "completed", None

        verifier_exit: int | None = None
        verifier_output: str = ""
        if post_run_cmd and exec_status == "completed":
            (work / ".tarebeam_reply.txt").write_text("\n\n".join(assistant_texts), encoding="utf-8")
            try:
                vp = subprocess.run(post_run_cmd, cwd=str(work), capture_output=True, text=True, timeout=30)
                verifier_exit = vp.returncode
                verifier_output = (vp.stdout + "\n" + vp.stderr).strip()[-600:]
            except subprocess.TimeoutExpired:
                verifier_exit = 124
                verifier_output = "verifier_timeout"

        return {
            "observer": OBSERVER_CONTRACT,
            "events": events,
            "execution_status": exec_status,
            "execution_reason": exec_reason,
            "invoked_skill": invoked_skills[0] if invoked_skills else None,
            "invoked_skills": invoked_skills,
            "reply": "\n\n".join(assistant_texts),
            "served_model": served_model,
            "harness_version": harness_version,
            "loaded_skills": loaded_skill_names,
            "wall_ms": result_wall_ms if result_wall_ms is not None else observer_wall_ms,
            "input_tokens": None,
            "output_tokens": None,
            "cost_usd": None,
            "files_modified": files_modified,
            "verifier_exit_code": verifier_exit,
            "verifier_output": verifier_output,
            "stderr_tail": stderr[-300:] if stderr else "",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Observe one isolated GitHub Copilot CLI task run.")
    parser.add_argument("--prompt", required=True)
    parser.add_argument("--model", default="claude-haiku-4.5")
    parser.add_argument("--skill-name")
    parser.add_argument("--skill-dir", type=Path)
    parser.add_argument("--available-tools", default="skill,view,edit")
    parser.add_argument("--inherit-auth", action="store_true", help="Opt in to linking local Copilot CLI auth files into isolated COPILOT_HOME")
    parser.add_argument("--allow-all-tools", action="store_true", help="Opt in to non-interactive tool approval inside the isolated temp workdir")
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--contract", action="store_true", help="Print observer capability contract and exit")
    args = parser.parse_args(argv)
    if args.contract:
        print(json.dumps(OBSERVER_CONTRACT, indent=2, sort_keys=True))
        return 0
    out = run_observed_task(
        prompt=args.prompt,
        model=args.model,
        skill_name=args.skill_name,
        skill_dir=args.skill_dir,
        available_tools=args.available_tools,
        inherit_auth=args.inherit_auth,
        allow_all_tools=args.allow_all_tools,
        timeout_s=args.timeout,
    )
    print(json.dumps({k: v for k, v in out.items() if k != "events"}, indent=2, sort_keys=True))
    return 0 if out["execution_status"] == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
