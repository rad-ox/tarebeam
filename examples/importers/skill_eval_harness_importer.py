#!/usr/bin/env python3
"""Import `adewale/skill-eval-harness` benchmark.json outputs into Tarebeam neutral JSONL.

Maps `without_skill` -> `no_skill`, `old_skill` -> `stable`, `with_skill` -> `candidate`.
Preserves binary task pass (`objective_passed == objective_total` when total > 0),
observed `elapsed_ms` -> `wall_ms`, and records unobserved token/cost/routing fields
honestly as `null` rather than fabricating zeros.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

VARIANT_TO_ARM = {
    "without_skill": "no_skill",
    "old_skill": "stable",
    "with_skill": "candidate",
}


def import_benchmark(
    benchmark_path: Path,
    out_dir: Path,
    *,
    skill_name: str | None = None,
    negative_case_ids: set[str] | None = None,
    stable_benchmark_path: Path | None = None,
) -> dict[str, Path]:
    data = json.loads(benchmark_path.read_text(encoding="utf-8"))
    resolved_skill = skill_name or data.get("skill_name") or "imported-skill"
    neg_ids = set(negative_case_ids or ())
    by_arm: dict[str, list[dict]] = {}
    models_by_arm: dict[str, set[str]] = {}

    def ingest_rows(rows: list[dict], force_arm: str | None = None) -> None:
        seen_case_arm_trial: set[tuple[str, str, str | None]] = set()
        seen_case_arm: dict[tuple[str, str], set[str | None]] = {}
        for row in rows:
            arm = force_arm or VARIANT_TO_ARM.get(str(row.get("variant")))
            if arm is None:
                continue
            cid = str(row["case_id"])
            raw_run_num = row.get("run_number")
            raw_trial_id = row.get("trial_id")
            run_number = None
            if raw_run_num is not None:
                if type(raw_run_num) is not int or raw_run_num < 1:
                    raise ValueError(f"invalid run_number {raw_run_num!r} for ({arm}, {cid})")
                run_number = raw_run_num
            trial_id = str(raw_trial_id) if isinstance(raw_trial_id, str) and raw_trial_id.strip() else (
                f"run-{run_number}" if run_number is not None else None
            )
            prior_trials = seen_case_arm.setdefault((arm, cid), set())
            if (arm, cid, trial_id) in seen_case_arm_trial:
                raise ValueError(f"duplicate ({arm}, {cid}, {trial_id!r}) in benchmark results")
            if prior_trials and ((trial_id is None) != (None in prior_trials)):
                raise ValueError(f"mixed unnumbered and trial-identified rows for ({arm}, {cid})")
            seen_case_arm_trial.add((arm, cid, trial_id))
            prior_trials.add(trial_id)

            is_neg = cid in neg_ids or row.get("should_trigger") is False
            missing = bool(row.get("missing_output"))
            valid = row.get("execution_valid") is not False and not missing
            obj_total = row.get("objective_total") or 0
            obj_passed = row.get("objective_passed") or 0
            passed = bool(valid and obj_total > 0 and obj_passed == obj_total)
            model = row.get("model")
            if isinstance(model, str) and model:
                models_by_arm.setdefault(arm, set()).add(model)

            elapsed = row.get("elapsed_ms")
            if elapsed is None and isinstance(row.get("metrics"), dict):
                elapsed = row["metrics"].get("elapsed_ms")
            # Prefer metadata.json next to run_base if elapsed_ms wasn't copied into result row
            if elapsed is None and isinstance(row.get("run_base"), str):
                meta_file = Path(row["run_base"]) / "metadata.json"
                if meta_file.is_file():
                    try:
                        elapsed = json.loads(meta_file.read_text(encoding="utf-8")).get("elapsed_ms")
                    except (OSError, ValueError):
                        elapsed = None

            rec = {
                "task_id": cid,
                "arm": arm,
                "execution_status": "completed" if valid else "incomplete",
                "execution_reason": None if valid else ("missing_output" if missing else "execution_invalid"),
                "passed": passed,
                "invoked_skill": None,
                "expected_skill": None if is_neg else resolved_skill,
                "negative_trigger_case": is_neg,
                "handoff_valid": valid,
                "authority_breaches": [],
                "input_tokens": row.get("input_tokens"),
                "output_tokens": row.get("output_tokens"),
                "wall_ms": elapsed,
                "cost_usd": row.get("cost_usd"),
            }
            if trial_id is not None:
                rec["trial_id"] = trial_id
            if run_number is not None:
                rec["run_number"] = run_number
            by_arm.setdefault(arm, []).append(rec)

    ingest_rows(data.get("results", []))
    if stable_benchmark_path is not None:
        stable_data = json.loads(stable_benchmark_path.read_text(encoding="utf-8"))
        # Allow importing a separate baseline benchmark's `with_skill` arm as `stable`
        stable_rows = [r for r in stable_data.get("results", []) if r.get("variant") in ("old_skill", "with_skill")]
        ingest_rows(stable_rows, force_arm="stable")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for arm, records in sorted(by_arm.items()):
        records.sort(key=lambda r: (r["task_id"], r.get("run_number") or 0, r.get("trial_id") or ""))
        dest = out_dir / f"{arm}.neutral.jsonl"
        lines = []
        models = sorted(models_by_arm.get(arm, set()))
        if len(models) == 1:
            lines.append(json.dumps({
                "type": "tarebeam.run_metadata",
                "run_metadata": {
                    "arm": arm,
                    "harness": "skill_eval_harness_import",
                    "model_id": models[0],
                    "observer_id": "tarebeam.skill_eval_harness_importer",
                    "observer_version": "0.4.1",
                },
            }, sort_keys=True, separators=(",", ":")))
        for rec in records:
            lines.append(json.dumps(rec, sort_keys=True, separators=(",", ":")))
        dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written[arm] = dest
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import skill-eval-harness benchmark.json to Tarebeam JSONL.")
    parser.add_argument("--benchmark", type=Path, required=True)
    parser.add_argument("--stable-benchmark", type=Path, help="Optional separate benchmark whose with_skill arm becomes stable")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--skill-name")
    parser.add_argument("--negative-case", action="append", default=[], help="Case ID treated as a negative routing case")
    args = parser.parse_args(argv)
    written = import_benchmark(
        args.benchmark,
        args.out_dir,
        skill_name=args.skill_name,
        negative_case_ids=set(args.negative_case),
        stable_benchmark_path=args.stable_benchmark,
    )
    print(json.dumps({arm: str(p) for arm, p in written.items()}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
