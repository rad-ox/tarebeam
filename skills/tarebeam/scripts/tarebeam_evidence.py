"""Optional advisory evidence/1 (tarebeam.eval@1) export and RFC 8785 JCS verification.

Explicitly separates trace integrity (`trace_integrity`, file digests & replay)
from oracle/label reliability (`label_reliability`, oracle_mode & judge
disagreements) so downstream verifiers such as Assertide can bound claims per
runner and model without ever promoting trace integrity to label validity.
"""
from __future__ import annotations

from hashlib import sha256
from math import isfinite
from pathlib import Path
import re

from tarebeam_core import AUTHORITY, SCHEMAS, digest, strict_json, verify_detailed
from tarebeam_traces import ARMS, ORACLE_MODES, read_harness_profile, read_traces

EVIDENCE_SCHEMA = "evidence/1"
EVIDENCE_PROFILE = "tarebeam.eval@1"
ENGINE_VERSION = "0.6.0"
HEX64_RE = re.compile(r"^[a-f0-9]{64}$")

_CTRL_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _jcs_string(text: str) -> str:
    out = ['"']
    for ch in text:
        mapped = _CTRL_ESCAPES.get(ch)
        if mapped is not None:
            out.append(mapped)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not isfinite(value):
        raise ValueError(f"non-finite JSON number {value!r}")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    x = abs(value)
    raw = repr(x)
    if "e" in raw or "E" in raw:
        mantissa, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa, exp = raw, 0
    if "." in mantissa:
        whole, frac = mantissa.split(".", 1)
        digits = whole + frac
        n = len(whole) + exp
    else:
        digits = mantissa
        n = len(mantissa) + exp
    # Strip leading zeros (adjusting decimal position n) and trailing zeros.
    stripped = digits.lstrip("0")
    n -= len(digits) - len(stripped)
    digits = stripped.rstrip("0") or "0"
    k = len(digits)
    # ECMAScript 2015 §7.1.12.1 / RFC 8785 §3.2.2.3
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    elif k == 1:
        e = n - 1
        body = f"{digits}e{'+' if e >= 0 else ''}{e}"
    else:
        e = n - 1
        body = f"{digits[0]}.{digits[1:]}e{'+' if e >= 0 else ''}{e}"
    return sign + body


def _jcs_encode(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value.keys(), key=lambda k: k.encode("utf-16-be")):
            if not isinstance(key, str):
                raise ValueError(f"JCS object keys must be strings, got {type(key).__name__}")
            items.append(f"{_jcs_string(key)}:{_jcs_encode(value[key])}")
        return "{" + ",".join(items) + "}"
    raise ValueError(f"unsupported JCS value type {type(value).__name__}")


def jcs_canonical(value) -> bytes:
    """Serialize a JSON value per RFC 8785 (JSON Canonicalization Scheme)."""
    return _jcs_encode(value).encode("utf-8")


def _extract_trace_observations(report: dict, inputs: list[str | Path]) -> dict | None:
    if not inputs:
        return None
    by_sha = {digest(Path(p).read_bytes()): Path(p) for p in inputs}
    hp_entry = next((item for item in report["inputs"] if item.get("role") == "harness_profile"), None)
    harness_profile = (
        read_harness_profile(by_sha[hp_entry["sha256"]])[0]
        if hp_entry is not None and hp_entry["sha256"] in by_sha
        else None
    )
    trace_entries = [item for item in report["inputs"] if item.get("role") in ("base", "head", "no_skill")]
    if not trace_entries:
        return None

    role_arms = {
        "base": {"stable", "no_skill"},
        "head": {"candidate", "no_skill"},
        "no_skill": {"no_skill"},
    }
    all_records = []
    meta_by_arm = {}
    for entry in trace_entries:
        path = by_sha.get(entry["sha256"])
        if path is None:
            continue
        units, source = read_traces(
            path, "auto", entry["role"], role_arms[entry["role"]], harness_profile=harness_profile
        )
        for arm_key, meta in source.get("run_metadata", {}).items():
            if arm_key in ARMS:
                meta_by_arm[arm_key] = meta
            elif arm_key == "__default__":
                for arm_name in source.get("arms_present", ()):
                    meta_by_arm.setdefault(arm_name, meta)
        all_records.extend(units.values())

    if not all_records:
        return None

    mode_counts = {"executable": 0, "judge": 0, "mixed": 0, "unlabeled": 0}
    judge_observed = 0
    judge_disagreement_ids = set()
    constraint_losses = []
    per_arm_totals = {}
    per_arm_exec = {}

    for rec in sorted(all_records, key=lambda t: (t.arm, t.task_id, t.trial_id or "")):
        eff_mode = rec.oracle_mode
        if eff_mode is None:
            eff_mode = meta_by_arm.get(rec.arm, {}).get("oracle_mode")
        if eff_mode in ORACLE_MODES:
            mode_counts[eff_mode] += 1
        else:
            mode_counts["unlabeled"] += 1

        if rec.judge_disagreement is not None:
            judge_observed += 1
            if rec.judge_disagreement:
                judge_disagreement_ids.add(f"{rec.arm}:{rec.task_id}")

        if rec.lost_constraints:
            constraint_losses.append({
                "arm": rec.arm,
                "task_id": rec.task_id,
                "invoked_skills": list(rec.invoked_skills),
                "multi_step": len(rec.invoked_skills) > 1,
                "lost_constraints": list(rec.lost_constraints),
                "passed": rec.passed,
            })

        ex = per_arm_exec.setdefault(rec.arm, {
            "total_runs": 0,
            "completed_runs": 0,
            "incomplete_runs": 0,
            "negative_completed_abstentions": 0,
            "negative_incomplete_runs": 0,
            "negative_false_triggers": 0,
        })
        ex["total_runs"] += 1
        if rec.execution_status == "incomplete":
            ex["incomplete_runs"] += 1
            if rec.negative_trigger_case:
                ex["negative_incomplete_runs"] += 1
        else:
            ex["completed_runs"] += 1
            if rec.negative_trigger_case:
                if rec.invoked_skill is None:
                    ex["negative_completed_abstentions"] += 1
                else:
                    ex["negative_false_triggers"] += 1

        tot = per_arm_totals.setdefault(rec.arm, {
            "total_runs": 0,
            "completed_successes": 0,
            "failed_or_incomplete_runs": 0,
            "cost_usd_values": [],
            "wall_ms_values": [],
            "input_tokens_values": [],
            "output_tokens_values": [],
        })
        tot["total_runs"] += 1
        if rec.execution_status != "incomplete" and rec.passed:
            tot["completed_successes"] += 1
        else:
            tot["failed_or_incomplete_runs"] += 1
        if rec.cost_usd is not None:
            tot["cost_usd_values"].append(rec.cost_usd)
        if rec.wall_ms is not None:
            tot["wall_ms_values"].append(rec.wall_ms)
        if rec.input_tokens is not None:
            tot["input_tokens_values"].append(rec.input_tokens)
        if rec.output_tokens is not None:
            tot["output_tokens_values"].append(rec.output_tokens)

    total_obs = sum(mode_counts.values())
    observed_modes = [m for m in ORACLE_MODES if mode_counts[m] > 0]
    if not observed_modes:
        derived_mode = None
    elif len(observed_modes) == 1 and mode_counts["unlabeled"] == 0:
        derived_mode = observed_modes[0]
    else:
        derived_mode = "mixed"

    formatted_totals = {}
    for arm, tot in sorted(per_arm_totals.items()):
        n = tot["total_runs"]
        succ = tot["completed_successes"]
        c_vals = tot["cost_usd_values"]
        w_vals = tot["wall_ms_values"]
        in_vals = tot["input_tokens_values"]
        out_vals = tot["output_tokens_values"]
        cost_complete = len(c_vals) == n and n > 0
        wall_complete = len(w_vals) == n and n > 0
        formatted_totals[arm] = {
            "total_runs": n,
            "completed_successes": succ,
            "failed_or_incomplete_runs": tot["failed_or_incomplete_runs"],
            "total_cost_usd": round(sum(c_vals), 10) if c_vals else None,
            "cost_per_success_usd": round(sum(c_vals) / succ, 10) if (cost_complete and succ > 0) else None,
            "total_wall_ms": round(sum(w_vals), 6) if w_vals else None,
            "wall_ms_per_success": round(sum(w_vals) / succ, 6) if (wall_complete and succ > 0) else None,
            "total_input_tokens": sum(in_vals) if len(in_vals) == n and n > 0 else None,
            "total_output_tokens": sum(out_vals) if len(out_vals) == n and n > 0 else None,
        }

    return {
        "derived_oracle_mode": derived_mode,
        "oracle_mode_counts": mode_counts,
        "executable_oracle_coverage": {
            "numerator": mode_counts["executable"],
            "denominator": total_obs,
            "rate": round(mode_counts["executable"] / total_obs, 8) if total_obs else None,
        },
        "judge_observed_runs": judge_observed,
        "judge_disagreement_ids": sorted(judge_disagreement_ids),
        "constraint_losses": constraint_losses,
        "per_arm_execution": per_arm_exec,
        "per_arm_totals": formatted_totals,
    }


def _claim_ceiling(oracle_mode: str | None, oracle_provenance: str, replayed: bool, disagreement_count: int | None) -> str:
    disagreed = bool(disagreement_count is not None and disagreement_count > 0)
    if oracle_mode == "executable":
        if oracle_provenance == "trace_observed" and replayed and not disagreed:
            return "executable_oracle_verified"
        return "executable_oracle_declared"
    if oracle_mode == "mixed":
        return "mixed_oracle_with_judge_disagreements" if disagreed else "mixed_oracle_advisory"
    if oracle_mode == "judge":
        return "judge_dependent_with_disagreements" if disagreed else "judge_dependent_advisory"
    return "oracle_unverified"


def _routing_deltas_from_compare(report: dict) -> dict:
    arms = report["arms"]
    per_arm = {}
    for arm_name, summary in sorted(arms.items()):
        per_arm[arm_name] = {
            "routing_precision": summary["routing_precision"]["rate"],
            "routing_recall": summary["routing_recall"]["rate"],
            "negative_trigger_fpr": summary["negative_trigger_fpr"]["rate"],
            "handoff_integrity": summary["handoff_integrity"]["rate"],
        }
    delta = {}
    if "stable" in per_arm and "candidate" in per_arm:
        for key in ("routing_precision", "routing_recall", "negative_trigger_fpr", "handoff_integrity"):
            s_val = per_arm["stable"][key]
            c_val = per_arm["candidate"][key]
            delta[f"candidate_minus_stable_{key}"] = (
                round(c_val - s_val, 8) if (s_val is not None and c_val is not None) else None
            )
    return {"per_arm": per_arm, "candidate_vs_stable_delta": delta}


def export_evidence(
    report_path: str | Path,
    inputs: list[str | Path] | tuple[str | Path, ...] = (),
    *,
    oracle_mode: str | None = None,
    judge_disagreements: int | None = None,
) -> dict:
    """Export a verified compare/4 or matrix/1 receipt as a deterministic evidence/1 envelope."""
    if oracle_mode is not None and oracle_mode not in ORACLE_MODES:
        raise ValueError(f"oracle_mode must be one of {', '.join(ORACLE_MODES)}")
    if judge_disagreements is not None and (type(judge_disagreements) is not int or judge_disagreements < 0):
        raise ValueError("judge_disagreements must be a nonnegative integer")
    if oracle_mode == "executable" and judge_disagreements is not None and judge_disagreements > 0:
        raise ValueError("judge_disagreements > 0 is incompatible with oracle_mode='executable'")

    input_list = list(inputs)
    det = verify_detailed(report_path, input_list)
    if not det["valid"]:
        raise ValueError(f"cannot export evidence from invalid receipt: {det['reason']}")

    report = strict_json(Path(report_path).read_bytes().decode("utf-8"))
    schema = report.get("schema")
    if schema not in (SCHEMAS[1], SCHEMAS[2]):
        raise ValueError(f"export-evidence requires {SCHEMAS[1]!r} or {SCHEMAS[2]!r}, got {schema!r}")

    is_compare = schema == SCHEMAS[1]
    trace_obs = _extract_trace_observations(report, input_list) if is_compare else None

    if trace_obs is not None and trace_obs["derived_oracle_mode"] is not None:
        observed_mode = trace_obs["derived_oracle_mode"]
        if oracle_mode is not None and oracle_mode != observed_mode:
            raise ValueError(
                f"declared --oracle-mode {oracle_mode!r} disagrees with trace-observed oracle_mode {observed_mode!r}"
            )
        resolved_mode = observed_mode
        oracle_provenance = "trace_observed"
    elif oracle_mode is not None:
        resolved_mode = oracle_mode
        oracle_provenance = "caller_declared"
    else:
        resolved_mode = None
        oracle_provenance = "unverified"

    if trace_obs is not None and trace_obs["judge_observed_runs"] > 0:
        obs_dis = len(trace_obs["judge_disagreement_ids"])
        if judge_disagreements is not None and judge_disagreements != obs_dis:
            raise ValueError(
                f"declared --judge-disagreements {judge_disagreements} disagrees with trace-observed {obs_dis}"
            )
        if resolved_mode == "executable" and obs_dis > 0:
            raise ValueError("trace-observed judge_disagreements > 0 is incompatible with oracle_mode='executable'")
        judge_block = {
            "observed_runs": trace_obs["judge_observed_runs"],
            "disagreement_count": obs_dis,
            "disagreement_rate": round(obs_dis / trace_obs["judge_observed_runs"], 8),
            "witness_ids": trace_obs["judge_disagreement_ids"],
        }
    elif judge_disagreements is not None:
        judge_block = {
            "observed_runs": None,
            "disagreement_count": judge_disagreements,
            "disagreement_rate": None,
            "witness_ids": [],
        }
    else:
        judge_block = {
            "observed_runs": 0 if resolved_mode == "executable" else None,
            "disagreement_count": 0 if resolved_mode == "executable" else None,
            "disagreement_rate": 0.0 if resolved_mode == "executable" else None,
            "witness_ids": [],
        }

    if is_compare:
        arm_ident = report["identity"]["arms"]
        pairs = sorted({
            (info.get("harness") or info.get("adapter") or "unknown", info.get("model_id") or "unknown")
            for info in arm_ident.values()
        })
        runners = sorted({r for r, _ in pairs})
        models = sorted({m for _, m in pairs})
        c_ident = arm_ident.get("candidate", {})
        s_ident = arm_ident.get("stable", {})
        policy = report["policy"]
        primary = report["comparisons"][policy["primary_pair"]]
        ns = report["comparisons"].get("candidate_vs_no_skill")
        cand_arm = report["arms"]["candidate"]
        cand_fpr = cand_arm["negative_trigger_fpr"]
        eff = report["efficiency"]
        fd = report["frontier_diagnostics"]

        cand_neg_abstentions = (
            cand_fpr["denominator"] - cand_fpr["numerator"]
            if cand_fpr["denominator"] >= cand_fpr["numerator"]
            else 0
        )

        source_block = {
            "receipt_schema": schema,
            "receipt_sha256": report["report_sha256"],
            "policy_name": policy["name"],
            "policy_sha256": report["policy_sha256"],
            "scope": policy["scope"],
            "verdict": report["verdict"],
            "change_profile": report["change_profile"],
            "exit_code": report["exit_code"],
        }
        claim_scope = {
            "runners": runners,
            "models": models,
            "runner_model_pairs": [{"runner": r, "model": m} for r, m in pairs],
            "coexistence_scope": report["identity"]["coexistence_scope"],
            "workload_sha256": c_ident.get("workload_sha256"),
            "stable_skill_payload_sha256": s_ident.get("skill_payload_sha256"),
            "candidate_skill_payload_sha256": c_ident.get("skill_payload_sha256"),
            "task_count": report["task_count"],
            "negative_case_count": cand_fpr["planned_denominator"],
            "trial_mode": report["repetitions"]["mode"],
            "bounded_to_observed_runners_and_models": True,
            "cannot_generalize_to_untested_runners": True,
        }
        exp_status = report["identity"]["status"]
        diagnostics = {
            "primary_pair": policy["primary_pair"],
            "primary_lift_pp": primary["lift_pp"],
            "primary_mcnemar_p": primary["mcnemar_p"],
            "primary_evidence_status": primary["evidence_status"],
            "candidate_vs_no_skill_lift_pp": ns["lift_pp"] if ns else None,
            "candidate_negative_fpr": cand_fpr["rate"],
            "candidate_negative_fpr_upper95": cand_fpr["clopper_pearson_upper95"],
            "candidate_negative_abstentions": cand_neg_abstentions,
            "candidate_incomplete_tasks": cand_arm["execution"]["incomplete"],
            "candidate_negative_incomplete_tasks": cand_fpr["incomplete"],
            "authority_breach_count": len(report["authority_breaches"]),
            "critical_failure_count": len(report["witnesses"]["critical_failures"]),
            "routing_swap_count": len(report["witnesses"]["routing_swaps"]),
            "skill_drag_outcome_count": len(fd["skill_drag"]["outcome_drag_tasks"]),
            "skill_drag_overhead_count": len(fd["skill_drag"]["overhead_drag_tasks"]),
            "cost_and_latency": {
                "baseline_arm": eff["baseline_arm"],
                "baseline_cost_per_success_usd": eff["baseline_cost_per_success_usd"],
                "candidate_cost_per_success_usd": eff["candidate_cost_per_success_usd"],
                "cost_savings_ratio": eff["cost_savings_ratio"],
                "baseline_wall_ms_per_success": eff["baseline_wall_ms_per_success"],
                "candidate_wall_ms_per_success": eff["candidate_wall_ms_per_success"],
                "cost_data_complete": eff["cost_data_complete"],
                "failure_inclusive_cost_per_success": True,
                "per_arm_totals": trace_obs["per_arm_totals"] if trace_obs else None,
            },
            "execution_breakdown": trace_obs["per_arm_execution"] if trace_obs else None,
            "multi_step_constraint_losses": trace_obs["constraint_losses"] if trace_obs else [],
            "routing_deltas": _routing_deltas_from_compare(report),
        }
    else:
        # tarebeam.matrix/1 multi-tier / multi-runner synthesis receipt
        pairs = sorted({
            (row.get("harness") or "unknown", row.get("model_id") or "unknown")
            for row in report["tiers"]
        })
        runners = sorted({r for r, _ in pairs})
        models = sorted({m for _, m in pairs})
        source_block = {
            "receipt_schema": schema,
            "receipt_sha256": report["report_sha256"],
            "policy_name": None,
            "policy_sha256": None,
            "scope": "multi_tier_matrix",
            "verdict": report["verdict"],
            "change_profile": None,
            "exit_code": report["exit_code"],
        }
        claim_scope = {
            "runners": runners,
            "models": models,
            "runner_model_pairs": [{"runner": r, "model": m} for r, m in pairs],
            "coexistence_scope": None,
            "workload_sha256": report["workload_sha256"],
            "stable_skill_payload_sha256": report["stable_payload_sha256"],
            "candidate_skill_payload_sha256": report["candidate_payload_sha256"],
            "task_count": report["task_count"],
            "negative_case_count": None,
            "trial_mode": None,
            "bounded_to_observed_runners_and_models": True,
            "cannot_generalize_to_untested_runners": True,
        }
        exp_status = "verified" if report.get("workload_sha256") else "unverified"
        diagnostics = {
            "reference_tier": report["reference_tier"],
            "tier_count": len(report["tiers"]),
            "diagnoses": [d["code"] for d in report["diagnoses"]],
            "tiers": [
                {
                    "tier": row["tier"],
                    "runner": row["harness"],
                    "model_id": row["model_id"],
                    "verdict": row["verdict"],
                    "primary_lift_pp": row["primary_lift_pp"],
                    "routing_recall": row["routing_recall"]["rate"],
                }
                for row in report["tiers"]
            ],
        }

    trace_integrity = {
        "receipt_digest_valid": True,
        "input_digests_valid": det["input_digests_valid"],
        "analysis_replayed": det["analysis_replayed"],
        "experiment_identity_status": exp_status,
        "experiment_identity_verified": bool(det["experiment_identity_verified"]),
        "capture_completeness": det["capture_completeness"],
        "provenance_status": det["provenance_status"],
        "inputs": report["inputs"],
        "proves_label_validity": False,
    }
    ceiling = _claim_ceiling(
        resolved_mode, oracle_provenance, det["analysis_replayed"], judge_block["disagreement_count"]
    )
    label_reliability = {
        "oracle_mode": resolved_mode,
        "oracle_provenance": oracle_provenance,
        "oracle_mode_counts": trace_obs["oracle_mode_counts"] if trace_obs else None,
        "executable_oracle_coverage": trace_obs["executable_oracle_coverage"] if trace_obs else None,
        "judge_disagreements": judge_block,
        "trace_integrity_does_not_establish_label_reliability": True,
        "advisory_claim_ceiling": ceiling,
    }

    claim_limits = [
        "advisory_only:owner_decision_null_and_action_authority_none",
        "trace_integrity_is_distinct_from_label_reliability",
        "bounded_to_runner_and_model_in_claim_scope",
        "provenance_unverified:joint_report_and_input_substitution_not_prevented",
    ]
    if not det["analysis_replayed"]:
        claim_limits.append("inputs_not_replayed_during_export")
    if det["capture_completeness"] != "complete":
        claim_limits.append(f"capture_completeness:{det['capture_completeness']}")
    if resolved_mode is None:
        claim_limits.append("oracle_mode_unverified")
    elif resolved_mode in ("judge", "mixed"):
        claim_limits.append(f"oracle_mode:{resolved_mode}:labels_partially_or_fully_judge_dependent")
    if judge_block["disagreement_count"] and judge_block["disagreement_count"] > 0:
        claim_limits.append(f"judge_disagreements_present:{judge_block['disagreement_count']}")

    envelope = {
        "schema": EVIDENCE_SCHEMA,
        "profile": EVIDENCE_PROFILE,
        "engine_version": ENGINE_VERSION,
        "canonicalization": "rfc8785-jcs",
        "advisory": True,
        **AUTHORITY,
        "source": source_block,
        "claim_scope": claim_scope,
        "trace_integrity": trace_integrity,
        "label_reliability": label_reliability,
        "diagnostics": diagnostics,
        "claim_limits": claim_limits,
    }
    envelope_sha = sha256(jcs_canonical(envelope)).hexdigest()
    return {**envelope, "envelope_sha256": envelope_sha}


def verify_evidence(path: str | Path, inputs: list[str | Path] | tuple[str | Path, ...] = ()) -> dict:
    """Verify an evidence/1 (tarebeam.eval@1) advisory envelope under RFC 8785 JCS."""
    result = {
        "valid": False,
        "reason": "Malformed evidence envelope",
        "schema_valid": False,
        "report_digest_valid": False,
        "input_digests_valid": None,
        "analysis_replayed": False,
        "experiment_identity_verified": None,
        "provenance_status": "unverified",
        "capture_completeness": "unknown",
        **AUTHORITY,
    }
    raw = Path(path).read_bytes()
    try:
        doc = strict_json(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return result
        if doc.get("schema") != EVIDENCE_SCHEMA or doc.get("profile") != EVIDENCE_PROFILE:
            result["reason"] = "Unrecognized evidence profile"
            return result
        if doc.get("canonicalization") != "rfc8785-jcs":
            result["reason"] = "Unsupported evidence canonicalization"
            return result
        if doc.get("advisory") is not True or any(doc.get(k) != v for k, v in AUTHORITY.items()):
            result["reason"] = "Evidence authority or advisory invariant mismatch"
            return result
        fingerprint = doc.pop("envelope_sha256", None)
        if not isinstance(fingerprint, str) or not HEX64_RE.fullmatch(fingerprint):
            result["reason"] = "Malformed envelope_sha256"
            return result
        if fingerprint != sha256(jcs_canonical(doc)).hexdigest():
            result["reason"] = "Evidence envelope JCS digest mismatch"
            return result
        result["report_digest_valid"] = True

        required = {
            "engine_version", "source", "claim_scope", "trace_integrity",
            "label_reliability", "diagnostics", "claim_limits",
        }
        if not required <= doc.keys():
            result["reason"] = "Missing evidence envelope fields"
            return result

        ti = doc["trace_integrity"]
        lr = doc["label_reliability"]
        cs = doc["claim_scope"]
        src = doc["source"]
        if not (isinstance(ti, dict) and isinstance(lr, dict) and isinstance(cs, dict) and isinstance(src, dict)):
            result["reason"] = "Malformed evidence envelope sections"
            return result
        if ti.get("proves_label_validity") is not False:
            result["reason"] = "Trace integrity cannot claim label validity"
            return result
        if lr.get("trace_integrity_does_not_establish_label_reliability") is not True:
            result["reason"] = "Label reliability separation invariant violated"
            return result
        if cs.get("bounded_to_observed_runners_and_models") is not True or cs.get("cannot_generalize_to_untested_runners") is not True:
            result["reason"] = "Runner/model claim-scope boundary invariant violated"
            return result

        omode = lr.get("oracle_mode")
        if omode is not None and omode not in ORACLE_MODES:
            result["reason"] = "Invalid label_reliability.oracle_mode"
            return result
        jd = lr.get("judge_disagreements")
        if not isinstance(jd, dict):
            result["reason"] = "Malformed label_reliability.judge_disagreements"
            return result
        dc = jd.get("disagreement_count")
        if dc is not None and (type(dc) is not int or dc < 0):
            result["reason"] = "Invalid judge_disagreements.disagreement_count"
            return result
        if omode == "executable" and dc is not None and dc > 0:
            result["reason"] = "Executable oracle mode cannot carry positive judge disagreements"
            return result

        if not isinstance(src.get("receipt_sha256"), str) or not HEX64_RE.fullmatch(src["receipt_sha256"]):
            result["reason"] = "Malformed source.receipt_sha256"
            return result

        result["schema_valid"] = True
        result["experiment_identity_verified"] = bool(ti.get("experiment_identity_verified"))
        result["capture_completeness"] = ti.get("capture_completeness", "unknown")

        input_list = list(inputs)
        if input_list:
            source_receipt_path = None
            other_inputs = []
            for p in input_list:
                candidate = Path(p)
                try:
                    parsed = strict_json(candidate.read_bytes().decode("utf-8"))
                except (OSError, ValueError):
                    other_inputs.append(candidate)
                    continue
                if isinstance(parsed, dict) and parsed.get("schema") == src.get("receipt_schema"):
                    if source_receipt_path is not None:
                        result["input_digests_valid"] = False
                        result["reason"] = "Multiple source receipts supplied"
                        return result
                    source_receipt_path = candidate
                else:
                    other_inputs.append(candidate)

            if source_receipt_path is None:
                result["input_digests_valid"] = False
                result["reason"] = "Source receipt missing from --input"
                return result

            src_det = verify_detailed(source_receipt_path, other_inputs)
            if not src_det["valid"]:
                result["input_digests_valid"] = False
                result["reason"] = f"Source receipt verification failed: {src_det['reason']}"
                return result
            src_doc = strict_json(source_receipt_path.read_bytes().decode("utf-8"))
            if src_doc.get("report_sha256") != src["receipt_sha256"]:
                result["input_digests_valid"] = False
                result["reason"] = "Source receipt SHA-256 mismatch"
                return result
            result["input_digests_valid"] = True
            result["analysis_replayed"] = bool(src_det["analysis_replayed"])

    except (OSError, KeyError, ValueError, RecursionError):
        return result

    result["valid"] = True
    if not inputs:
        result["reason"] = "Evidence envelope RFC 8785 JCS digest matches; source receipt not checked"
    elif result["analysis_replayed"]:
        result["reason"] = "Evidence envelope JCS digest, source receipt, and trace replay match"
    else:
        result["reason"] = "Evidence envelope JCS digest and source receipt match"
    return result
