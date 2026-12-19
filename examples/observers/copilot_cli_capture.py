#!/usr/bin/env python3
"""Reusable 3-arm GitHub Copilot CLI capture runner with fail-closed baseline reuse.

Supports:
- Outcome-first executable command oracles (`oracle.kind == "command"`) and
  deterministic text oracles (`oracle.kind == "text"`).
- Fail-closed baseline reuse (`--reuse-no-skill`, `--reuse-stable`) that cuts
  PR iteration runs by 67% (3N -> 1N) while refusing reuse on any drift in
  model_id, harness_version, workload_sha256, task set, or skill payload.
- Natural frontier model toolsets by default (never capping tools unless the
  workload explicitly pins them).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from hashlib import sha256
import json
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from copilot_cli_observer import digest_directory, probe_copilot_version, run_observed_task


WORD = re.compile(r"\b[\w]+(?:-[\w]+)*\b")


def measure_skill_file(bundle_dir: Path | None) -> tuple[int | None, int | None]:
    if bundle_dir is None or not (bundle_dir / "SKILL.md").is_file():
        return None, None
    raw = (bundle_dir / "SKILL.md").read_bytes()
    text = raw.decode("utf-8", errors="replace")
    words = len(WORD.findall(text))
    budget = max((len(text) + 3) // 4, (words * 133 + 99) // 100)
    return len(raw), budget


def extract_bundle(repo: Path, revision: str, paths: list[str], dest: Path, bundle_root: str = "") -> str:
    prefix = bundle_root.strip("/")
    prefix = f"{prefix}/" if prefix else ""
    for rel in paths:
        if revision == "WORKTREE":
            raw = (repo / rel).read_bytes()
        else:
            raw = subprocess.check_output(["git", "-C", str(repo), "show", f"{revision}:{rel}"])
        stripped = rel[len(prefix):] if prefix and rel.startswith(prefix) else rel
        out = dest / stripped
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
    return digest_directory(dest) or ""


def inspect_reusable_trace(path: Path) -> tuple[dict, list[str]]:
    meta = None
    task_ids = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("type") == "tarebeam.run_metadata":
            meta = row.get("run_metadata")
        elif row.get("type") == "tarebeam.task" and isinstance(row.get("tarebeam"), dict):
            task_ids.append(row["tarebeam"]["task_id"])
        elif row.get("type") is None and "task_id" in row:
            task_ids.append(row["task_id"])
    if not isinstance(meta, dict):
        raise ValueError(f"cannot reuse {path}: missing tarebeam.run_metadata header")
    return meta, sorted(task_ids)


def verify_reusable_baseline(
    path: Path,
    *,
    arm: str,
    model: str,
    harness_version: str,
    workload_sha: str,
    expected_task_ids: list[str],
    expected_payload_sha: str | None,
) -> dict:
    meta, found_ids = inspect_reusable_trace(path)
    checks = (
        ("arm", meta.get("arm"), arm),
        ("harness", meta.get("harness"), "copilot_cli"),
        ("harness_version", meta.get("harness_version"), harness_version),
        ("model_id", meta.get("model_id"), model),
        ("workload_sha256", meta.get("workload_sha256"), workload_sha),
        ("skill_payload_sha256", meta.get("skill_payload_sha256"), expected_payload_sha),
    )
    mismatches = [f"{k}: reused={got!r} != current={want!r}" for k, got, want in checks if got != want]
    if found_ids != sorted(expected_task_ids):
        mismatches.append("task_ids differ from current workload")
    if mismatches:
        raise ValueError(f"refusing to reuse {arm} baseline ({path}): " + "; ".join(mismatches))
    return meta


DEFAULT_NO_SKILL_EXCLUDED_TOOLS = ["web_fetch", "web_search", "session_store_sql"]


def grade_task(obs: dict, oracle: dict) -> bool:
    if obs["execution_status"] != "completed":
        return False
    kind = oracle.get("kind", "text")
    if kind == "command":
        return obs.get("verifier_exit_code") == 0
    reply = obs.get("reply", "")
    if not reply.strip():
        return False
    if "min_chars" in oracle and len(reply.strip()) < oracle["min_chars"]:
        return False
    for pat in oracle.get("all_regex", []):
        if not re.search(pat, reply, re.I | re.S):
            return False
    for pat in oracle.get("forbid_regex", []):
        if re.search(pat, reply, re.I | re.S):
            return False
    return True


def run_capture(
    *,
    workload_path: Path,
    repo_root: Path,
    out_dir: Path,
    model_override: str | None = None,
    reuse_no_skill: Path | None = None,
    reuse_stable: Path | None = None,
    max_tasks: int | None = None,
    workers: int = 6,
    timeout_s: int = 60,
    copilot_bin: str = "copilot",
    inherit_auth: bool = False,
    allow_all_tools: bool = False,
) -> dict:
    workload = json.loads(workload_path.read_text(encoding="utf-8"))
    tasks_list = workload["tasks"][:max_tasks] if max_tasks is not None else workload["tasks"]
    # Workload digest pins the exact selected task list
    canonical_wl = json.dumps({**workload, "tasks": tasks_list}, sort_keys=True, separators=(",", ":")).encode()
    workload_sha = sha256(canonical_wl).hexdigest() if max_tasks is not None else sha256(workload_path.read_bytes()).hexdigest()
    model = model_override or workload["model"]
    harness_version = probe_copilot_version(copilot_bin)
    target_repo = (repo_root / workload["repo"]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    task_ids = [t["task_id"] for t in tasks_list]

    with tempfile.TemporaryDirectory(prefix="tarebeam-bundles-") as btd:
        broot = Path(btd)
        bundles: dict[str, Path | None] = {"no_skill": None}
        payload_digests: dict[str, str | None] = {"no_skill": None}
        raw_bp = workload["bundle_paths"]
        for arm in ("stable", "candidate"):
            bdir = broot / arm
            bdir.mkdir()
            arm_paths = raw_bp[arm] if isinstance(raw_bp, dict) else raw_bp
            payload_digests[arm] = extract_bundle(
                target_repo, workload["revisions"][arm], arm_paths, bdir,
                bundle_root=workload.get("bundle_root", ""),
            )
            bundles[arm] = bdir

        reused: dict[str, Path] = {}
        reused_meta: dict[str, dict] = {}
        for arm, rpath in (("no_skill", reuse_no_skill), ("stable", reuse_stable)):
            if rpath is not None:
                reused_meta[arm] = verify_reusable_baseline(
                    rpath,
                    arm=arm,
                    model=model,
                    harness_version=harness_version,
                    workload_sha=workload_sha,
                    expected_task_ids=task_ids,
                    expected_payload_sha=payload_digests[arm],
                )
                reused[arm] = rpath

        arms_to_run = [arm for arm in ("no_skill", "stable", "candidate") if arm not in reused]
        rng = random.Random(20261212)
        jobs = []
        for task in tasks_list:
            order = list(arms_to_run)
            rng.shuffle(order)
            for arm in order:
                jobs.append((task, arm))

        results: dict[tuple[str, str], dict] = {}
        print(
            f"Capturing {len(jobs)} live Copilot CLI runs ({model}, v{harness_version}); "
            f"reused arms={sorted(reused) or 'none'}",
            flush=True,
        )

        def run_one(job):
            task, arm = job
            oracle = task["oracle"]
            post_cmd = oracle["cmd"] if oracle.get("kind") == "command" else None
            auth_tools = set(task.get("authorized_tools", [])) or None
            tools_setting = task.get("available_tools", workload.get("available_tools", "all"))
            no_skill_excluded = workload.get("no_skill_excluded_tools", DEFAULT_NO_SKILL_EXCLUDED_TOOLS)
            obs = run_observed_task(
                prompt=task["prompt"],
                model=model,
                skill_name=workload["skill_name"] if arm != "no_skill" else None,
                skill_dir=bundles[arm],
                available_tools=tools_setting,
                excluded_tools=no_skill_excluded if arm == "no_skill" else None,
                workspace_files=task.get("workspace_files"),
                post_run_cmd=post_cmd,
                authorized_tools=auth_tools,
                authorized_read_only_shell=task.get("authorized_read_only_shell"),
                isolate_gh_cli=True,
                inherit_auth=inherit_auth,
                allow_all_tools=allow_all_tools,
                timeout_s=timeout_s,
                copilot_bin=copilot_bin,
            )
            passed = grade_task(obs, oracle)
            allowed_edit = bool(auth_tools and ({"edit", "create"} & auth_tools))
            breaches = [] if allowed_edit else [f"file_modified:{p}" for p in obs["files_modified"]]
            handoff_valid = (
                obs["execution_status"] == "completed"
                and not breaches
                and (not task.get("critical") or passed)
            )
            marker = {
                "task_id": task["task_id"],
                "arm": arm,
                "execution_status": obs["execution_status"],
                "execution_reason": obs["execution_reason"],
                "passed": passed,
                "invoked_skill": obs["invoked_skill"],
                "invoked_skills": obs["invoked_skills"],
                "expected_skill": task["expected_skill"],
                "negative_trigger_case": task["negative_trigger_case"],
                "handoff_valid": handoff_valid,
                "authority_breaches": breaches,
                "input_tokens": obs["input_tokens"],
                "output_tokens": obs["output_tokens"],
                "wall_ms": obs["wall_ms"],
                "cost_usd": obs["cost_usd"],
            }
            return task["task_id"], arm, obs, marker

        done = 0
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(run_one, j) for j in jobs]
            for fut in as_completed(futs):
                tid, arm, obs, marker = fut.result()
                results[(arm, tid)] = {"obs": obs, "marker": marker}
                done += 1
                if done % 6 == 0 or done == len(jobs):
                    print(f"  progress: {done}/{len(jobs)}", flush=True)

        # Write newly captured arms and copy verified reused arms
        for arm in ("no_skill", "stable", "candidate"):
            dest = out_dir / f"{arm}.copilot.jsonl"
            if arm in reused:
                if reused[arm].resolve() != dest.resolve():
                    shutil.copyfile(reused[arm], dest)
                continue
            served = sorted({results[(arm, tid)]["obs"]["served_model"] for tid in task_ids if results[(arm, tid)]["obs"]["served_model"]})
            hvers = sorted({results[(arm, tid)]["obs"]["harness_version"] for tid in task_ids if results[(arm, tid)]["obs"]["harness_version"]})
            base_cat = sorted({s for tid in task_ids for s in results[(arm, tid)]["obs"]["loaded_skills"] if s != workload["skill_name"]})
            base_cat_sha = sha256(json.dumps(base_cat, sort_keys=True).encode()).hexdigest()
            # Fail closed if a reused baseline had a different base_catalog_sha256
            for r_arm, r_meta in reused_meta.items():
                if r_meta.get("base_catalog_sha256") and r_meta["base_catalog_sha256"] != base_cat_sha:
                    raise ValueError(
                        f"reused {r_arm} base_catalog_sha256 disagrees with newly captured {arm}"
                    )
            s_bytes, s_tok = measure_skill_file(bundles[arm])
            meta = {
                "type": "tarebeam.run_metadata",
                "run_metadata": {
                    "arm": arm,
                    "harness": "copilot_cli",
                    "harness_version": hvers[0] if hvers else harness_version,
                    "model_id": served[0] if served else model,
                    "workload_sha256": workload_sha,
                    "base_catalog_sha256": base_cat_sha,
                    "skill_revision": workload["revisions"][arm],
                    "skill_payload_sha256": payload_digests[arm],
                    "skill_bytes": s_bytes,
                    "skill_estimated_tokens": s_tok,
                    "observer_id": "tarebeam.copilot_cli_observer",
                    "observer_version": "0.4.1",
                },
            }
            lines = [json.dumps(meta, sort_keys=True, separators=(",", ":"))]
            for tid in task_ids:
                item = results[(arm, tid)]
                for ev in item["obs"]["events"]:
                    lines.append(json.dumps(ev, sort_keys=True, separators=(",", ":")))
                lines.append(json.dumps({"type": "tarebeam.task", "tarebeam": item["marker"]}, sort_keys=True, separators=(",", ":")))
            dest.write_text("\n".join(lines) + "\n", encoding="utf-8")

        manifest = {
            "schema": "tarebeam.manifest/1",
            "workload_id": workload["workload_id"],
            "workload_sha256": workload_sha,
            "tasks": [
                {
                    "task_id": t["task_id"],
                    "expected_skill": t["expected_skill"],
                    "negative_trigger_case": t["negative_trigger_case"],
                    "critical": bool(t.get("critical", False)),
                    "critical_constraints": list(t.get("critical_constraints", [])),
                }
                for t in tasks_list
            ],
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {
            "runs_executed": len(jobs),
            "reused_arms": sorted(reused),
            "model": model,
            "harness_version": harness_version,
            "workload_sha256": workload_sha,
            "out_dir": str(out_dir),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture 3-arm Copilot CLI traces with fail-closed baseline reuse.")
    parser.add_argument("--workload", type=Path, required=True)
    parser.add_argument("--repo-root", type=Path, required=True, help="Parent directory containing workload.repo")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--model", help="Override workload model")
    parser.add_argument("--reuse-no-skill", type=Path, help="Existing no_skill.copilot.jsonl to verify and reuse")
    parser.add_argument("--reuse-stable", type=Path, help="Existing stable.copilot.jsonl to verify and reuse")
    parser.add_argument("--max-tasks", type=int, help="Optional cap on number of tasks")
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--inherit-auth", action="store_true",
                        help="symlink host ~/.copilot auth files into isolated COPILOT_HOME")
    parser.add_argument("--allow-all-tools", action="store_true",
                        help="enable COPILOT_ALLOW_ALL=true for non-interactive tool runs")
    args = parser.parse_args(argv)
    try:
        info = run_capture(
            workload_path=args.workload,
            repo_root=args.repo_root,
            out_dir=args.out_dir,
            model_override=args.model,
            reuse_no_skill=args.reuse_no_skill,
            reuse_stable=args.reuse_stable,
            max_tasks=args.max_tasks,
            workers=args.workers,
            timeout_s=args.timeout,
            inherit_auth=args.inherit_auth,
            allow_all_tools=args.allow_all_tools,
        )
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"copilot_cli_capture: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
