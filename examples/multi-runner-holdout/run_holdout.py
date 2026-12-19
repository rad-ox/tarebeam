#!/usr/bin/env python3
"""Offline multi-runner holdout harness for Tarebeam (Codex, Claude Code, Copilot).

Verifies:
1. All executable SkillsBench-style oracles in `oracles.py` match the trace labels
   recorded in the sanitized holdout files.
2. `doctor --check-traces`, `compare`, `verify`, `export-evidence` (RFC 8785 JCS),
   and `matrix` execute deterministically across all three runners.
3. 100% offline repeatability: executing the complete pipeline twice produces
   bit-for-bit identical `report_sha256` and `envelope_sha256` digests.

This harness replays sanitized offline fixtures only; it never calls any model
or network endpoint and never claims live execution on untested runners.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPTS = ROOT / "scripts"
for p in (str(SCRIPTS), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from oracles import EXECUTABLE_TASK_IDS, evaluate_executable_oracle  # noqa: E402
import tarebeam_core as core  # noqa: E402
from tarebeam_evidence import export_evidence, jcs_canonical, verify_evidence  # noqa: E402
from tarebeam_traces import read_traces  # noqa: E402

RUNNERS = (
    ("codex", "codex", "codex.jsonl"),
    ("claude_code", "claude-code", "claude.jsonl"),
    ("copilot", "copilot", "copilot.jsonl"),
)


def verify_executable_oracles(holdout_dir: Path = HERE) -> dict:
    """Re-run every executable oracle against `executable_artifacts.json` and reconcile with traces."""
    artifacts = json.loads((holdout_dir / "executable_artifacts.json").read_text(encoding="utf-8"))
    checked = 0
    for runner_key, subdir, ext in RUNNERS:
        for arm in ("no_skill", "stable", "candidate"):
            trace_path = holdout_dir / subdir / f"{arm.replace('_', '-')}.{ext}"
            units, _ = read_traces(trace_path, "auto", arm, {arm})
            by_tid = {tid: rec for (_, tid, _), rec in units.items()}
            for tid in EXECUTABLE_TASK_IDS:
                rec = by_tid[tid]
                if rec.oracle_mode != "executable":
                    raise ValueError(f"{runner_key}/{arm}/{tid}: expected oracle_mode='executable'")
                art = artifacts[runner_key][arm][tid]
                expected_pass, expected_lost = evaluate_executable_oracle(tid, art)
                expected_pass = False if rec.execution_status == "incomplete" else expected_pass
                if rec.passed != expected_pass:
                    raise ValueError(f"{runner_key}/{arm}/{tid}: oracle pass mismatch ({rec.passed} != {expected_pass})")
                if list(rec.lost_constraints) != expected_lost:
                    raise ValueError(
                        f"{runner_key}/{arm}/{tid}: oracle lost_constraints mismatch "
                        f"({list(rec.lost_constraints)} != {expected_lost})"
                    )
                checked += 1
    return {"executable_checks_verified": checked, "all_matched": True}


def _run_once(holdout_dir: Path) -> dict:
    manifest = holdout_dir / "manifest.json"
    policy = holdout_dir / "holdout.policy.json"
    runner_results = {}

    with tempfile.TemporaryDirectory(prefix="tarebeam-holdout-") as td:
        tmp = Path(td)
        matrix_specs = []
        matrix_files = []

        for runner_key, subdir, ext in RUNNERS:
            rdir = holdout_dir / subdir
            no_skill = rdir / f"no-skill.{ext}"
            stable = rdir / f"stable.{ext}"
            candidate = rdir / f"candidate.{ext}"

            preflight = core.check_traces_preflight([no_skill, stable, candidate], manifest_path=manifest)
            if not preflight["ok"] or preflight["identity"]["status"] != "verified":
                raise RuntimeError(f"{runner_key}: preflight failed: {preflight['identity']}")

            report = core.compare(
                stable, candidate, no_skill, "auto",
                manifest_path=manifest, policy_path=policy,
            )
            rep_path = tmp / f"{runner_key}.compare.json"
            rep_path.write_text(core.pretty(report) + "\n", encoding="utf-8")

            verify_res = core.verify_detailed(rep_path, [stable, candidate, no_skill, manifest, policy])
            if not (verify_res["valid"] and verify_res["analysis_replayed"] and verify_res["input_digests_valid"]):
                raise RuntimeError(f"{runner_key}: replay verify failed: {verify_res['reason']}")

            evidence = export_evidence(rep_path, [stable, candidate, no_skill, manifest, policy])
            ev_path = tmp / f"{runner_key}.evidence.json"
            ev_path.write_text(jcs_canonical(evidence).decode("utf-8") + "\n", encoding="utf-8")
            ev_ver = verify_evidence(ev_path, [rep_path, stable, candidate, no_skill, manifest, policy])
            if not (ev_ver["valid"] and ev_ver["analysis_replayed"]):
                raise RuntimeError(f"{runner_key}: evidence/1 verify failed: {ev_ver['reason']}")

            matrix_specs.append(f"{runner_key}={rep_path}")
            matrix_files.append(rep_path)

            cand_arm = report["arms"]["candidate"]
            stab_arm = report["arms"]["stable"]
            eff = report["efficiency"]
            diag = evidence["diagnostics"]
            runner_results[runner_key] = {
                "runner": report["identity"]["arms"]["candidate"]["harness"],
                "model_id": report["identity"]["arms"]["candidate"]["model_id"],
                "verdict": report["verdict"],
                "exit_code": report["exit_code"],
                "change_profile": report["change_profile"],
                "report_sha256": report["report_sha256"],
                "evidence_envelope_sha256": evidence["envelope_sha256"],
                "capture_completeness": verify_res["capture_completeness"],
                "candidate_pass_rate": cand_arm["pass"]["rate"],
                "candidate_routing_recall": cand_arm["routing_recall"]["rate"],
                "stable_routing_recall": stab_arm["routing_recall"]["rate"],
                "routing_recall_delta": diag["routing_deltas"]["candidate_vs_stable_delta"]["candidate_minus_stable_routing_recall"],
                "candidate_negative_abstentions": diag["candidate_negative_abstentions"],
                "candidate_negative_incomplete": diag["candidate_negative_incomplete_tasks"],
                "candidate_negative_false_triggers": cand_arm["negative_trigger_fpr"]["numerator"],
                "candidate_cost_per_success_usd": eff["candidate_cost_per_success_usd"],
                "baseline_cost_per_success_usd": eff["baseline_cost_per_success_usd"],
                "cost_savings_ratio": eff["cost_savings_ratio"],
                "oracle_mode": evidence["label_reliability"]["oracle_mode"],
                "advisory_claim_ceiling": evidence["label_reliability"]["advisory_claim_ceiling"],
                "judge_disagreements": evidence["label_reliability"]["judge_disagreements"]["disagreement_count"],
                "multi_step_constraint_losses": len(diag["multi_step_constraint_losses"]),
                "candidate_multi_step_constraint_losses": sum(
                    1 for item in diag["multi_step_constraint_losses"] if item["arm"] == "candidate"
                ),
            }

        mat = core.matrix(matrix_specs)
        mat_path = tmp / "matrix.json"
        mat_path.write_text(core.pretty(mat) + "\n", encoding="utf-8")
        mat_ver = core.verify_detailed(mat_path, matrix_files)
        if not (mat_ver["valid"] and mat_ver["analysis_replayed"]):
            raise RuntimeError(f"matrix replay verify failed: {mat_ver['reason']}")
        mat_ev = export_evidence(mat_path, matrix_files, oracle_mode="mixed")

    return {
        "mode": "sanitized_offline_fixture_replay",
        "live_model_calls": 0,
        "owner_decision": None,
        "action_authority": "none",
        "runners": runner_results,
        "matrix": {
            "verdict": mat["verdict"],
            "exit_code": mat["exit_code"],
            "reference_tier": mat["reference_tier"],
            "diagnoses": [d["code"] for d in mat["diagnoses"]],
            "report_sha256": mat["report_sha256"],
            "evidence_envelope_sha256": mat_ev["envelope_sha256"],
        },
    }


def run_holdout(holdout_dir: Path = HERE) -> dict:
    """Execute oracle checks and two independent full replays to prove 100% repeatability."""
    oracle_summary = verify_executable_oracles(holdout_dir)
    first = _run_once(holdout_dir)
    second = _run_once(holdout_dir)
    if first != second:
        raise RuntimeError("offline repeatability check failed: two replays diverged")
    return {
        **first,
        "oracles": oracle_summary,
        "offline_repeatability": {
            "runs_compared": 2,
            "identical_verdicts_and_digests": True,
        },
    }


def _render_md(summary: dict) -> str:
    lines = [
        "# Tarebeam Multi-Runner Holdout Replay (Sanitized Offline Fixtures)",
        "",
        f"- **Mode:** `{summary['mode']}` (`live_model_calls: {summary['live_model_calls']}`)",
        f"- **Executable oracle checks verified:** `{summary['oracles']['executable_checks_verified']}` (`all_matched: true`)",
        f"- **Offline repeatability (2x replay):** `{summary['offline_repeatability']['identical_verdicts_and_digests']}`",
        f"- **Cross-runner matrix verdict:** `{summary['matrix']['verdict']}` (diagnoses: `{', '.join(summary['matrix']['diagnoses'])}`)",
        "",
        "| Runner | Model | Verdict | Completeness | Recall (cand) | Neg abstentions / incomplete | Judge disagreements | Cand multi-step loss | Cost/success USD (cand vs stable) |",
        "| --- | --- | --- | --- | ---: | :---: | ---: | ---: | --- |",
    ]
    for key in ("codex", "claude_code", "copilot"):
        row = summary["runners"][key]
        lines.append(
            f"| `{row['runner']}` | `{row['model_id']}` | `{row['verdict']}` | `{row['capture_completeness']}` | "
            f"{100 * row['candidate_routing_recall']:.1f}% | "
            f"{row['candidate_negative_abstentions']} / {row['candidate_negative_incomplete']} | "
            f"{row['judge_disagreements']} | {row['candidate_multi_step_constraint_losses']} | "
            f"${row['candidate_cost_per_success_usd']:.5f} vs ${row['baseline_cost_per_success_usd']:.5f} |"
        )
    lines.append("")
    lines.append("`owner_decision: null` · `action_authority: none`")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json", "md"), default="md")
    args = parser.parse_args(argv)
    summary = run_holdout(HERE)
    print(json.dumps(summary, indent=2, sort_keys=True) if args.format == "json" else _render_md(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
