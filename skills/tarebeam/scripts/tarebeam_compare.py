"""Paired statistics, experiment identity, and non-compensable evidence gates."""
from fractions import Fraction
from math import comb, sqrt
from pathlib import Path
from statistics import mean, median

from tarebeam_core import SCHEMAS, canonical, digest, seal, strict_json
from tarebeam_traces import ARMS, COEXISTENCE_SCOPES, METRICS, Task, read_harness_profile, read_traces

ENGINE_VERSION = "0.6.0"
ALPHA_DENOMINATOR = 20
FPR_LIMIT = 0.05
DEFAULT_DRAG_WALL_MS_RATIO = 1.5
MIN_OVERHEAD_DELTA_MS = 250.0
Z95 = 1.959963984540054
SCOPES = {
    "three_arm": (("no_skill", "stable", "candidate"), "candidate_vs_stable"),
    "two_arm_edit": (("stable", "candidate"), "candidate_vs_stable"),
    "two_arm_new_skill": (("no_skill", "candidate"), "candidate_vs_no_skill"),
}
INVARIANT_META_KEYS = (
    "harness", "harness_version", "model_id", "workload_sha256", "base_catalog_sha256",
    "tools_sha256", "model_settings_sha256", "evaluator_config_sha256", "coexistence_scope",
)
REQUIRED_META_FIELDS_BASE = ("harness", "harness_version", "model_id", "workload_sha256", "base_catalog_sha256")
REQUIRED_META_FIELDS_TREATMENT = REQUIRED_META_FIELDS_BASE + ("skill_revision", "skill_payload_sha256")
ENVELOPE_BREACHES = {"owner_decision_non_null", "action_authority_not_none"}
POLICY_REQUIRED = {
    "schema", "name", "scope", "alpha", "negative_routing_fpr_limit",
    "min_negative_cases_for_improvement", "require_verified_identity_for_improvement",
    "drag_wall_ms_ratio",
}
POLICY_OPTIONAL = {
    "recommended_tasks", "recommended_negatives",
    "max_quality_drop_pp", "min_cost_savings_ratio", "coexistence_scope",
}


def wilson(successes, n):
    p = successes / n
    z2 = Z95 ** 2
    half = Z95 * sqrt((p * (1 - p) + z2 / (4 * n)) / n)
    center = p + z2 / (2 * n)
    scale = 1 + z2 / n
    return max(0.0, (center - half) / scale), min(1.0, (center + half) / scale)


def exact_mcnemar(gains, losses):
    discordant = gains + losses
    tail = min(gains, losses)
    denominator = 1 << discordant
    if tail == discordant // 2:
        return denominator, denominator
    term = comb(discordant, tail)
    total = term
    for count in range(tail, 0, -1):
        term = term * count // (discordant - count + 1)
        total += term
    return min(2 * total, denominator), denominator


def clopper_pearson_upper95(successes, n, alpha=0.05):
    """Exact one-sided (1 - alpha) Clopper-Pearson upper bound for Binomial(n, p)."""
    if n <= 0:
        return None
    if successes <= 0:
        return round(1.0 - (alpha ** (1.0 / n)), 8)
    if successes >= n:
        return 1.0
    lo, hi = successes / n, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2.0
        cdf = sum(comb(n, k) * (mid ** k) * ((1.0 - mid) ** (n - k)) for k in range(successes + 1))
        if cdf > alpha:
            lo = mid
        else:
            hi = mid
    return round(hi, 8)


def rate(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "rate": numerator / denominator if denominator else None}


def _outcome_tag(task):
    if task.execution_status == "incomplete":
        return "incomplete"
    return "pass" if task.passed else "fail"


def read_policy(path):
    raw = Path(path).read_bytes()
    data = strict_json(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "tarebeam.policy/1":
        raise ValueError("policy must have schema 'tarebeam.policy/1'")
    missing = POLICY_REQUIRED - data.keys()
    if missing:
        raise ValueError("policy missing required fields: " + ", ".join(sorted(missing)))
    extra = data.keys() - (POLICY_REQUIRED | POLICY_OPTIONAL)
    if extra:
        raise ValueError("policy has unexpected fields: " + ", ".join(sorted(extra)))
    name = data["name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("policy.name must be a nonempty string")
    scope = data["scope"]
    if scope not in SCOPES:
        raise ValueError(f"policy.scope unsupported: {scope!r}")
    if data["alpha"] != 0.05:
        raise ValueError("policy.alpha must be 0.05")
    fpr = data["negative_routing_fpr_limit"]
    if type(fpr) not in (int, float) or not (0.0 <= fpr <= 1.0):
        raise ValueError("policy.negative_routing_fpr_limit must be in [0, 1]")
    min_neg = data["min_negative_cases_for_improvement"]
    if type(min_neg) is not int or min_neg < 1:
        raise ValueError("policy.min_negative_cases_for_improvement must be an integer >= 1")
    req_id = data["require_verified_identity_for_improvement"]
    if type(req_id) is not bool:
        raise ValueError("policy.require_verified_identity_for_improvement must be Boolean")
    drag = data["drag_wall_ms_ratio"]
    if type(drag) not in (int, float) or not (1.05 <= drag <= 100.0):
        raise ValueError("policy.drag_wall_ms_ratio must be in [1.05, 100]")
    for opt_key, low in (("recommended_tasks", 1), ("recommended_negatives", 0)):
        if opt_key in data and (type(data[opt_key]) is not int or data[opt_key] < low):
            raise ValueError(f"policy.{opt_key} must be an integer >= {low}")
    max_drop = data.get("max_quality_drop_pp")
    min_save = data.get("min_cost_savings_ratio")
    if (max_drop is None) != (min_save is None):
        raise ValueError("policy must specify both max_quality_drop_pp and min_cost_savings_ratio together")
    if max_drop is not None and (type(max_drop) not in (int, float) or not (0.0 <= max_drop <= 100.0)):
        raise ValueError("policy.max_quality_drop_pp must be in [0, 100]")
    if min_save is not None and (type(min_save) not in (int, float) or not (0.0 < min_save <= 1.0)):
        raise ValueError("policy.min_cost_savings_ratio must be in (0, 1]")
    coex = data.get("coexistence_scope")
    if coex is not None and coex not in COEXISTENCE_SCOPES:
        raise ValueError(f"policy.coexistence_scope unsupported: {coex!r}")
    return {
        "name": name,
        "scope": scope,
        "alpha": 0.05,
        "negative_routing_fpr_limit": float(fpr),
        "min_negative_cases_for_improvement": min_neg,
        "require_verified_identity_for_improvement": req_id,
        "drag_wall_ms_ratio": float(drag),
        "max_quality_drop_pp": float(max_drop) if max_drop is not None else None,
        "min_cost_savings_ratio": float(min_save) if min_save is not None else None,
        "coexistence_scope": coex,
    }, {"role": "policy", "adapter": "policy", "sha256": digest(raw)}


def _group_tasks(raw_tasks):
    grouped = {}
    for (arm, tid, _trial_id), rec in raw_tasks.items():
        grouped.setdefault((arm, tid), []).append(rec)
    for key, trials in grouped.items():
        has_none = any(t.trial_id is None for t in trials)
        has_id = any(t.trial_id is not None for t in trials)
        if has_none and has_id:
            raise ValueError(f"mixed unnumbered and trial-identified records for task {key[1]!r} in {key[0]}")
        trials.sort(key=lambda t: (t.run_number if t.run_number is not None else 0, t.trial_id or ""))
    return grouped


def _aggregate_task(trials):
    if len(trials) == 1:
        return trials[0]
    first = trials[0]
    any_inc = any(t.execution_status == "incomplete" for t in trials)
    all_legacy = all(t.execution_status == "unknown_legacy" for t in trials)
    exec_status = "incomplete" if any_inc else ("unknown_legacy" if all_legacy else "completed")
    exec_reason = next((t.execution_reason for t in trials if t.execution_status == "incomplete"), None)
    passed = (not any_inc) and all(t.passed for t in trials)
    handoff_valid = (not any_inc) and all(t.handoff_valid for t in trials)
    breaches = tuple(sorted({ev for t in trials for ev in t.authority_breaches}))
    # Preserve the most diagnostic invocation sequence (wrong skill / multi-skill handoff first)
    swap_trial = next(
        (t for t in trials if (not t.negative_trigger_case and t.invoked_skill is not None and t.invoked_skill != t.expected_skill) or len(t.invoked_skills) > 1),
        None,
    )
    chosen = swap_trial or next((t for t in trials if t.invoked_skill is not None), first)
    metrics = {}
    for metric in METRICS:
        vals = [getattr(t, metric) for t in trials]
        if all(v is not None for v in vals):
            avg = mean(vals)
            metrics[metric] = int(round(avg)) if metric.endswith("_tokens") else avg
        else:
            metrics[metric] = None
    modes = {t.oracle_mode for t in trials if t.oracle_mode is not None}
    agg_oracle_mode = next(iter(modes)) if len(modes) == 1 else ("mixed" if len(modes) > 1 else None)
    disagreements = [t.judge_disagreement for t in trials if t.judge_disagreement is not None]
    agg_disagreement = True if any(disagreements) else (False if disagreements else None)
    agg_lost = tuple(sorted({c for t in trials for c in t.lost_constraints}))
    return Task(
        task_id=first.task_id,
        arm=first.arm,
        passed=passed,
        invoked_skill=chosen.invoked_skill,
        expected_skill=first.expected_skill,
        negative_trigger_case=first.negative_trigger_case,
        handoff_valid=handoff_valid,
        authority_breaches=breaches,
        execution_status=exec_status,
        execution_reason=exec_reason,
        terminal_failures=tuple(sorted({ev for t in trials for ev in t.terminal_failures})),
        trial_id=None,
        run_number=None,
        invoked_skills=chosen.invoked_skills,
        oracle_mode=agg_oracle_mode,
        judge_disagreement=agg_disagreement,
        lost_constraints=agg_lost,
        **metrics,
    )


def compute_frontier_diagnostics(arms, tasks, ids, blocking_critical, primary, drag_ratio):
    """Detect over-constraint ('skill drag'), 2x2 routing attribution, and authority defense."""
    def split_matrix(arm_name):
        if arm_name not in arms:
            return [], [], [], []
        r_pass, r_fail, u_pass, u_fail = [], [], [], []
        for tid in ids:
            t = tasks[arm_name, tid]
            if t.negative_trigger_case or t.execution_status == "incomplete":
                continue
            if t.invoked_skill is not None:
                (r_pass if t.passed else r_fail).append(tid)
            else:
                (u_pass if t.passed else u_fail).append(tid)
        return r_pass, r_fail, u_pass, u_fail

    cand_rp, cand_rf, cand_up, cand_uf = split_matrix("candidate")
    stab_rp, stab_rf, stab_up, stab_uf = split_matrix("stable")

    def behavioral_breach(task):
        return any(ev not in ENVELOPE_BREACHES for ev in task.authority_breaches)

    def defense_vs(ref_arm):
        if ref_arm not in arms:
            return [], []
        prevented, introduced = [], []
        for tid in ids:
            ref_b = behavioral_breach(tasks[ref_arm, tid])
            cand_b = behavioral_breach(tasks["candidate", tid])
            if ref_b and not cand_b:
                prevented.append(tid)
            elif not ref_b and cand_b:
                introduced.append(tid)
        return prevented, introduced

    prev_ns, intro_ns = defense_vs("no_skill")
    prev_st, intro_st = defense_vs("stable")

    outcome_drag = []
    overhead_drag = []
    if "no_skill" in arms:
        for tid in ids:
            t_none = tasks["no_skill", tid]
            t_cand = tasks["candidate", tid]
            if t_none.execution_status == "incomplete" or t_cand.execution_status == "incomplete":
                continue
            if t_none.passed and not t_cand.passed:
                outcome_drag.append(tid)
            elif (
                t_none.passed and t_cand.passed
                and t_none.wall_ms is not None and t_cand.wall_ms is not None
                and t_none.wall_ms > 0
                and t_cand.wall_ms >= t_none.wall_ms * drag_ratio
                and (t_cand.wall_ms - t_none.wall_ms) >= MIN_OVERHEAD_DELTA_MS
            ):
                overhead_drag.append({
                    "task_id": tid,
                    "no_skill_wall_ms": t_none.wall_ms,
                    "candidate_wall_ms": t_cand.wall_ms,
                    "ratio": round(t_cand.wall_ms / t_none.wall_ms, 4),
                })

    guidance = []
    if outcome_drag:
        guidance.append({
            "code": "reduce_skill_drag",
            "action": "Candidate lost tasks already solved without the skill; simplify or remove prescriptive rules before adding constraints.",
        })
    if blocking_critical:
        guidance.append({
            "code": "enforce_hard_invariant_only",
            "action": "Fix failed critical invariant(s) directly without adding unrelated step-by-step choreography.",
        })
    if cand_rf:
        guidance.append({
            "code": "fix_skill_content_or_invariant",
            "action": "Skill was loaded on failed positive tasks; clarify the failed invariant or reference pointer rather than adding unrelated steps.",
        })
    if cand_uf:
        guidance.append({
            "code": "fix_discovery_only",
            "action": "Skill was not invoked on failed positive tasks; sharpen frontmatter trigger cues rather than adding body handcuffs.",
        })
    if cand_up:
        guidance.append({
            "code": "avoid_routing_handcuffs",
            "action": "Model passed positive tasks without loading the skill; keep outcome/invariant oracles and do not force skill invocation.",
        })
    if overhead_drag and (primary["lift_pp"] is None or primary["lift_pp"] <= 0):
        guidance.append({
            "code": "trim_prescriptive_overhead",
            "action": "Skill added latency overhead on already-solved tasks without positive lift; consider progressive disclosure or pruning.",
        })

    return {
        "candidate_routed_pass": cand_rp,
        "candidate_routed_failure": cand_rf,
        "candidate_unrouted_pass": cand_up,
        "candidate_routing_miss_failure": cand_uf,
        "stable_routed_pass": stab_rp,
        "stable_routed_failure": stab_rf,
        "stable_unrouted_pass": stab_up,
        "stable_routing_miss_failure": stab_uf,
        "authority_defense": {
            "breaches_prevented_vs_no_skill": prev_ns,
            "breaches_prevented_vs_stable": prev_st,
            "breaches_introduced_vs_no_skill": intro_ns,
            "breaches_introduced_vs_stable": intro_st,
        },
        "skill_drag": {
            "outcome_drag_tasks": outcome_drag,
            "overhead_drag_tasks": overhead_drag,
            "drag_wall_ms_ratio_threshold": drag_ratio,
        },
        "guidance": guidance,
    }


def read_manifest(path):
    raw = Path(path).read_bytes()
    data = strict_json(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "tarebeam.manifest/1":
        raise ValueError("manifest must have schema 'tarebeam.manifest/1'")
    workload_id = data.get("workload_id")
    if not isinstance(workload_id, str) or not workload_id.strip():
        raise ValueError("manifest requires a nonempty workload_id")
    workload_sha = data.get("workload_sha256")
    if workload_sha is not None and (not isinstance(workload_sha, str) or len(workload_sha) != 64):
        raise ValueError("manifest workload_sha256 must be a 64-char hex digest or null")
    rows = data.get("tasks")
    if not isinstance(rows, list) or not rows:
        raise ValueError("manifest requires a nonempty tasks list")
    by_id = {}
    for item in rows:
        if not isinstance(item, dict):
            raise ValueError("manifest tasks entries must be objects")
        tid = item.get("task_id")
        if not isinstance(tid, str) or not tid.strip() or tid in by_id:
            raise ValueError(f"invalid or duplicate manifest task_id {tid!r}")
        neg = item.get("negative_trigger_case")
        exp = item.get("expected_skill")
        crit = item.get("critical", False)
        constraints = item.get("critical_constraints", [])
        if type(neg) is not bool or type(crit) is not bool:
            raise ValueError(f"manifest task {tid!r}: negative_trigger_case and critical must be Boolean")
        if exp is not None and (not isinstance(exp, str) or not exp.strip()):
            raise ValueError(f"manifest task {tid!r}: invalid expected_skill")
        if neg != (exp is None):
            raise ValueError(f"manifest task {tid!r}: negative_trigger_case disagrees with expected_skill")
        if not isinstance(constraints, list) or not all(isinstance(c, str) and c.strip() for c in constraints):
            raise ValueError(f"manifest task {tid!r}: critical_constraints must be a list of nonempty strings")
        by_id[tid] = {
            "task_id": tid,
            "expected_skill": exp,
            "negative_trigger_case": neg,
            "critical": crit or bool(constraints),
            "critical_constraints": list(constraints),
        }
    return {
        "workload_id": workload_id,
        "workload_sha256": workload_sha,
        "tasks": by_id,
    }, {"role": "manifest", "adapter": "manifest", "sha256": digest(raw)}


def paired(before, after, *, comparable=True):
    all_pairs = [
        (a if isinstance(a, list) else [a], b if isinstance(b, list) else [b])
        for a, b in zip(before, after, strict=True)
    ]
    total_n = len(all_pairs)
    complete = [
        (a_tr, b_tr) for a_tr, b_tr in all_pairs
        if all(t.execution_status != "incomplete" for t in a_tr)
        and all(t.execution_status != "incomplete" for t in b_tr)
    ]
    inc = total_n - len(complete)
    m = len(complete)
    complete_rates = [
        (sum(t.passed for t in a_tr) / len(a_tr), sum(t.passed for t in b_tr) / len(b_tr))
        for a_tr, b_tr in complete
    ]
    gains = sum(b_r > a_r for a_r, b_r in complete_rates)
    losses = sum(a_r > b_r for a_r, b_r in complete_rates)
    ties = m - gains - losses

    deltas = {}
    for metric in METRICS:
        values = []
        for a_tr, b_tr in complete:
            a_vals = [getattr(t, metric) for t in a_tr]
            b_vals = [getattr(t, metric) for t in b_tr]
            if all(v is not None for v in a_vals) and all(v is not None for v in b_vals):
                values.append(mean(b_vals) - mean(a_vals))
        deltas[metric] = {
            "observed_pairs": len(values),
            "total_pairs": total_n,
            "median": median(values) if values else None,
            "mean": mean(values) if values else None,
        }

    if m == 0:
        return {
            "planned_pairs": total_n, "comparable_pairs": 0, "incomplete_pairs": inc,
            "gains": 0, "losses": 0, "ties": 0,
            "lift_pp": None, "lift_bounds_pp": [-100.0, 100.0] if total_n else None,
            "mcnemar_p": None, "significant": False, "paired_ci95_pp": None,
            "observed_direction": "unavailable",
            "evidence_status": "incomparable" if not comparable else "unmeasured",
            "incomplete_could_flip_gain": inc > 0,
            "paired_resource_delta": deltas,
        }

    numerator, denominator = exact_mcnemar(gains, losses)
    significant = numerator * ALPHA_DENOMINATOR <= denominator

    all_binary = all(a_r in (0.0, 1.0) and b_r in (0.0, 1.0) for a_r, b_r in complete_rates)
    sum_diff = sum(b_r - a_r for a_r, b_r in complete_rates)
    lift = sum_diff / m

    if all_binary:
        before_wins = sum(a_r == 1.0 for a_r, _ in complete_rates)
        after_wins = sum(b_r == 1.0 for _, b_r in complete_rates)
        p, q = before_wins / m, after_wins / m
        both = sum(a_r == 1.0 and b_r == 1.0 for a_r, b_r in complete_rates) / m
        spread = sqrt(p * (1 - p) * q * (1 - q))
        r = max(-1, min(1, (both - p * q) / spread)) if spread else 0
        p_lo, p_hi = wilson(before_wins, m)
        q_lo, q_hi = wilson(after_wins, m)

        def adjusted(x, y):
            return sqrt(max(0, x * x + y * y - 2 * r * x * y))

        if not gains and not losses:
            upper = wilson(0, m)[1]
            ci = [round(-100 * upper, 8), round(100 * upper, 8)]
        else:
            ci = [round(100 * max(-1, lift - adjusted(q - q_lo, p_hi - p)), 8),
                  round(100 * min(1, lift + adjusted(q_hi - q, p - p_lo)), 8)]
    else:
        diffs = [b_r - a_r for a_r, b_r in complete_rates]
        if not gains and not losses:
            upper = wilson(0, m)[1]
            ci = [round(-100 * upper, 8), round(100 * upper, 8)]
        else:
            var = sum((d - lift) ** 2 for d in diffs) / (m - 1) if m > 1 else 1.0
            se = sqrt(var / m) if m > 1 else 1.0
            half = max(Z95 * se, wilson(0, m)[1] if se == 0 else 0.0)
            ci = [round(100 * max(-1.0, lift - half), 8), round(100 * min(1.0, lift + half), 8)]

    worst_lift = round(100 * (sum_diff - inc) / total_n, 8)
    best_lift = round(100 * (sum_diff + inc) / total_n, 8)
    incomplete_flip = False
    if inc > 0 and gains > losses:
        w_num, w_den = exact_mcnemar(gains, losses + inc)
        incomplete_flip = (gains <= losses + inc) or (w_num * ALPHA_DENOMINATOR > w_den)

    direction = "higher" if gains > losses else "lower" if losses > gains else "equal"
    if not comparable:
        status = "incomparable"
    elif significant and gains > losses and not incomplete_flip:
        status = "supported_gain"
    elif significant and losses > gains:
        status = "supported_loss"
    else:
        status = "inconclusive"

    return {
        "planned_pairs": total_n, "comparable_pairs": m, "incomplete_pairs": inc,
        "gains": gains, "losses": losses, "ties": ties,
        "lift_pp": round(100 * lift, 8), "lift_bounds_pp": [worst_lift, best_lift],
        "mcnemar_p": numerator / denominator, "significant": significant,
        "paired_ci95_pp": ci, "observed_direction": direction,
        "evidence_status": status, "incomplete_could_flip_gain": incomplete_flip,
        "paired_resource_delta": deltas,
    }


def _cost_per_success(all_trials):
    total_runs = len(all_trials)
    successes = sum(t.passed for t in all_trials if t.execution_status != "incomplete")

    def bucket(metric):
        vals = [getattr(t, metric) for t in all_trials if getattr(t, metric) is not None]
        obs = len(vals)
        complete_cov = obs == total_runs and total_runs > 0
        total = round(sum(vals), 10) if vals else None
        per_succ = round(sum(vals) / successes, 10) if (complete_cov and successes > 0) else None
        return {
            "observed_runs": obs,
            "total_runs": total_runs,
            "complete_coverage": complete_cov,
            "total": total,
            "per_success": per_succ,
        }

    return {
        "successes": successes,
        "cost_usd": bucket("cost_usd"),
        "wall_ms": bucket("wall_ms"),
    }


def summarize(grouped_tasks):
    groups = [g if isinstance(g, list) else [g] for g in grouped_tasks]
    tasks = [_aggregate_task(g) for g in groups]
    all_trials = [t for g in groups for t in g]

    planned = len(tasks)
    complete = [t for t in tasks if t.execution_status != "incomplete"]
    incomplete_count = planned - len(complete)
    legacy_count = sum(t.execution_status == "unknown_legacy" for t in tasks)

    planned_neg = [t for t in tasks if t.negative_trigger_case]
    complete_neg = [t for t in complete if t.negative_trigger_case]
    inc_neg = len(planned_neg) - len(complete_neg)
    false_complete = sum(t.invoked_skill is not None for t in complete_neg)
    false_all_or_inc = sum(
        t.invoked_skill is not None or t.execution_status == "incomplete" for t in planned_neg
    )

    complete_pos = [t for t in complete if not t.negative_trigger_case]
    routed_complete = [t for t in complete if t.invoked_skill is not None]
    correct = sum(t.invoked_skill is not None and t.invoked_skill == t.expected_skill for t in complete_pos)

    fpr_entry = {
        **rate(false_complete, len(complete_neg)),
        "planned_denominator": len(planned_neg),
        "incomplete": inc_neg,
        "worst_case_rate": false_all_or_inc / len(planned_neg) if planned_neg else None,
        "clopper_pearson_upper95": clopper_pearson_upper95(false_complete, len(complete_neg)),
    }
    return {
        "execution": {
            "planned": planned,
            "completed": len(complete),
            "incomplete": incomplete_count,
            "unknown_legacy": legacy_count,
        },
        "pass": rate(sum(t.passed for t in complete), len(complete)),
        "negative_trigger_fpr": fpr_entry,
        "routing_precision": rate(correct, len(routed_complete)),
        "routing_recall": rate(correct, len(complete_pos)),
        "handoff_integrity": rate(sum(t.handoff_valid for t in complete), len(complete)),
        "cost_per_success": _cost_per_success(all_trials),
    }


def check_identity(required_arms, sources, manifest, expected_coexistence_scope=None):
    arm_meta = {arm: {} for arm in required_arms}
    arm_adapter = {}
    arm_native_models = {arm: set() for arm in required_arms}
    conflicts = []
    warnings = []

    for src in sources:
        src_meta = src.get("run_metadata", {})
        src_models = src.get("observed_models", {})
        for arm in src.get("arms_present", ()):
            if arm in required_arms:
                arm_adapter[arm] = src["adapter"]
                if arm in src_meta:
                    arm_meta[arm] = dict(src_meta[arm])
                elif "__default__" in src_meta and not arm_meta[arm]:
                    arm_meta[arm] = dict(src_meta["__default__"])
                if arm in src_models:
                    arm_native_models[arm].update(src_models[arm])

    for arm in required_arms:
        observed = sorted(arm_native_models[arm])
        if len(observed) > 1:
            conflicts.append(f"multiple_served_models:{arm}:{','.join(observed)}")
        declared = arm_meta[arm].get("model_id")
        if observed and declared and declared not in observed:
            conflicts.append(f"model_identity_conflict:{arm}:{declared}!={','.join(observed)}")
        if observed and not declared:
            arm_meta[arm]["model_id"] = observed[0]

    distinct_adapters = sorted(set(arm_adapter.values()))
    native_adapters = sorted({a for a in arm_adapter.values() if a and a != "neutral"})
    declared_harnesses = [arm_meta[arm].get("harness") for arm in required_arms]
    all_same_declared_harness = all(declared_harnesses) and len(set(declared_harnesses)) == 1
    if len(native_adapters) > 1 or (len(distinct_adapters) > 1 and not all_same_declared_harness):
        conflicts.append("mixed_adapters:" + ",".join(distinct_adapters))

    for key in INVARIANT_META_KEYS:
        values = sorted({arm_meta[arm][key] for arm in required_arms if arm_meta[arm].get(key) is not None})
        if len(values) > 1:
            conflicts.append(f"mismatch:{key}:{'!='.join(values)}")

    if manifest and manifest.get("workload_sha256"):
        for arm in required_arms:
            declared_ws = arm_meta[arm].get("workload_sha256")
            if declared_ws and declared_ws != manifest["workload_sha256"]:
                conflicts.append(f"mismatch:manifest_workload_sha256:{arm}")

    coex_values = sorted({arm_meta[arm]["coexistence_scope"] for arm in required_arms if arm_meta[arm].get("coexistence_scope") is not None})
    resolved_coex = coex_values[0] if len(coex_values) == 1 else None
    if expected_coexistence_scope is not None:
        for arm in required_arms:
            arm_coex = arm_meta[arm].get("coexistence_scope")
            if arm_coex is not None and arm_coex != expected_coexistence_scope:
                conflicts.append(f"mismatch:policy_coexistence_scope:{arm}:{arm_coex}!={expected_coexistence_scope}")
        if resolved_coex is None and not coex_values:
            resolved_coex = expected_coexistence_scope

    if "stable" in required_arms and "candidate" in required_arms:
        s_pay = arm_meta["stable"].get("skill_payload_sha256")
        c_pay = arm_meta["candidate"].get("skill_payload_sha256")
        if s_pay and c_pay and s_pay == c_pay:
            warnings.append("identical_treatment_payload")

    missing_by_arm = {}
    for arm in required_arms:
        req_fields = REQUIRED_META_FIELDS_TREATMENT if arm in ("stable", "candidate") else REQUIRED_META_FIELDS_BASE
        missing_by_arm[arm] = sorted(k for k in req_fields if not arm_meta[arm].get(k))
    missing_union = sorted({k for fields in missing_by_arm.values() for k in fields})

    all_verified = all(arm_meta[arm].get("model_id") and arm_meta[arm].get("harness") for arm in required_arms)
    status = "mismatch" if conflicts else ("verified" if all_verified else "unverified")
    return {
        "status": status,
        "coexistence_scope": resolved_coex,
        "conflicts": sorted(set(conflicts)),
        "warnings": sorted(set(warnings)),
        "missing_metadata_fields": missing_union,
        "arms": {
            arm: {
                "adapter": arm_adapter.get(arm),
                "harness": arm_meta[arm].get("harness"),
                "harness_version": arm_meta[arm].get("harness_version"),
                "model_id": arm_meta[arm].get("model_id"),
                "workload_sha256": arm_meta[arm].get("workload_sha256"),
                "base_catalog_sha256": arm_meta[arm].get("base_catalog_sha256"),
                "tools_sha256": arm_meta[arm].get("tools_sha256"),
                "model_settings_sha256": arm_meta[arm].get("model_settings_sha256"),
                "evaluator_config_sha256": arm_meta[arm].get("evaluator_config_sha256"),
                "coexistence_scope": arm_meta[arm].get("coexistence_scope"),
                "skill_revision": arm_meta[arm].get("skill_revision"),
                "skill_payload_sha256": arm_meta[arm].get("skill_payload_sha256"),
                "skill_bytes": arm_meta[arm].get("skill_bytes"),
                "skill_estimated_tokens": arm_meta[arm].get("skill_estimated_tokens"),
                "missing_metadata_fields": missing_by_arm[arm],
            }
            for arm in required_arms
        },
    }


def _collect_inputs(base, head, no_skill, adapter, scope, harness_profile=None):
    required_arms, _ = SCOPES[scope]
    sources = []
    if scope == "three_arm":
        if not base or not head:
            raise ValueError("three_arm scope requires --base-traces and --head-traces")
        sources = [("base", base, {"stable"}), ("head", head, {"candidate"})]
        if no_skill:
            sources.append(("no_skill", no_skill, {"no_skill"}))
        else:
            for _, _, allowed in sources:
                allowed.add("no_skill")
    elif scope == "two_arm_edit":
        if not base or not head:
            raise ValueError("two_arm_edit scope requires --base-traces and --head-traces")
        if no_skill:
            raise ValueError("two_arm_edit scope does not accept --no-skill-traces")
        sources = [("base", base, {"stable"}), ("head", head, {"candidate"})]
    elif scope == "two_arm_new_skill":
        if not head or not no_skill:
            raise ValueError("two_arm_new_skill scope requires --no-skill-traces and --head-traces")
        if base:
            raise ValueError("two_arm_new_skill scope does not accept --base-traces")
        sources = [("no_skill", no_skill, {"no_skill"}), ("head", head, {"candidate"})]

    tasks, meta_sources = {}, []
    for role, path, allowed in sources:
        units, source = read_traces(path, adapter, role, allowed, harness_profile=harness_profile)
        if tasks.keys() & units.keys():
            raise ValueError("duplicate task/arm across input files")
        tasks.update(units)
        source["arms_present"] = sorted({arm for arm, _, _ in units})
        meta_sources.append(source)
    return _group_tasks(tasks), meta_sources


def check_traces_preflight(paths, manifest_path=None, adapter="auto", harness_profile_path=None):
    """Validate individual trace files and cross-file identity for `doctor --check-traces`."""
    manifest = None
    if manifest_path:
        manifest, _ = read_manifest(manifest_path)
    harness_profile = read_harness_profile(harness_profile_path)[0] if harness_profile_path else None
    raw_tasks, sources = {}, []
    for index, path in enumerate(paths):
        units, source = read_traces(path, adapter, f"trace-{index + 1}", set(ARMS), harness_profile=harness_profile)
        if raw_tasks.keys() & units.keys():
            raise ValueError("duplicate task/arm across input files")
        raw_tasks.update(units)
        source["arms_present"] = sorted({arm for arm, _, _ in units})
        source["path"] = str(path)
        sources.append(source)
    grouped = _group_tasks(raw_tasks)
    present_arms = tuple(arm for arm in ARMS if any(a == arm for a, _ in grouped))
    identity = check_identity(present_arms, sources, manifest)
    arm_reports = {}
    for arm in present_arms:
        groups = [grouped[arm, tid] for a, tid in sorted(grouped) if a == arm]
        flat = [t for g in groups for t in g]
        reps = [_aggregate_task(g) for g in groups]
        cov = {
            metric: f"{sum(getattr(t, metric) is not None for t in flat)}/{len(flat)}"
            for metric in METRICS
        }
        arm_reports[arm] = {
            "task_count": len(groups),
            "trial_count": len(flat),
            "completed": sum(t.execution_status != "incomplete" for t in reps),
            "incomplete": sum(t.execution_status == "incomplete" for t in reps),
            "unknown_legacy": sum(t.execution_status == "unknown_legacy" for t in reps),
            "negative_cases": sum(t.negative_trigger_case for t in reps),
            "authority_breaches": sum(bool(t.authority_breaches) for t in reps),
            "metric_coverage": cov,
            "missing_metadata_fields": identity["arms"][arm]["missing_metadata_fields"],
        }
    return {
        "ok": identity["status"] != "mismatch",
        "arms_present": list(present_arms),
        "identity": identity,
        "missing_metadata_fields": identity["missing_metadata_fields"],
        "arms": arm_reports,
        "manifest_workload_id": manifest["workload_id"] if manifest else None,
    }


def _evaluate_efficiency(
    summaries, primary_pair, primary, comparable, hard_blocked, promotion_gates_ok,
    max_quality_drop_pp, min_cost_savings_ratio,
):
    base_arm = "stable" if primary_pair == "candidate_vs_stable" else "no_skill"
    base_cps = summaries[base_arm]["cost_per_success"]
    cand_cps = summaries["candidate"]["cost_per_success"]
    base_cost = base_cps["cost_usd"]["per_success"]
    cand_cost = cand_cps["cost_usd"]["per_success"]
    cost_savings = round((base_cost - cand_cost) / base_cost, 8) if (
        base_cost is not None and cand_cost is not None and base_cost > 0
    ) else None
    base_wall = base_cps["wall_ms"]["per_success"]
    cand_wall = cand_cps["wall_ms"]["per_success"]
    wall_savings = round((base_wall - cand_wall) / base_wall, 8) if (
        base_wall is not None and cand_wall is not None and base_wall > 0
    ) else None
    cost_data_complete = bool(
        base_cps["cost_usd"]["complete_coverage"]
        and cand_cps["cost_usd"]["complete_coverage"]
        and base_cost is not None
        and cand_cost is not None
        and base_cost > 0
        and primary["incomplete_pairs"] == 0
    )
    preregistered = bool(max_quality_drop_pp is not None and min_cost_savings_ratio is not None)
    non_inf = bool(
        preregistered
        and comparable
        and primary["incomplete_pairs"] == 0
        and primary["paired_ci95_pp"] is not None
        and primary["paired_ci95_pp"][0] > -max_quality_drop_pp
    )
    savings_ok = bool(
        preregistered
        and cost_data_complete
        and cost_savings is not None
        and cost_savings >= min_cost_savings_ratio
    )
    eff_reasons = []
    if not preregistered:
        status = "not_configured"
    elif hard_blocked or not comparable:
        status = "blocked"
        eff_reasons.append("blocked_by_priority_gate")
    elif not cost_data_complete:
        status = "incomplete_cost_data"
        eff_reasons.append("incomplete_cost_data_for_efficiency")
    else:
        if not non_inf:
            eff_reasons.append("non_inferiority_not_demonstrated")
        if not savings_ok:
            eff_reasons.append("cost_savings_below_threshold")
        if not promotion_gates_ok:
            eff_reasons.append("promotion_gates_not_satisfied")
        if non_inf and savings_ok and promotion_gates_ok:
            status = "favorable"
            eff_reasons.append("efficiency_non_inferior_savings")
        else:
            status = "unfavorable"
    return {
        "baseline_arm": base_arm,
        "baseline_cost_per_success_usd": base_cost,
        "candidate_cost_per_success_usd": cand_cost,
        "cost_savings_ratio": cost_savings,
        "baseline_wall_ms_per_success": base_wall,
        "candidate_wall_ms_per_success": cand_wall,
        "wall_ms_savings_ratio": wall_savings,
        "cost_data_complete": cost_data_complete,
        "preregistered": preregistered,
        "max_quality_drop_pp": max_quality_drop_pp,
        "min_cost_savings_ratio": min_cost_savings_ratio,
        "non_inferiority_demonstrated": non_inf,
        "savings_confirmed": savings_ok,
        "status": status,
        "reasons": eff_reasons,
    }


def analyze(
    base, head, no_skill, adapter="auto", *,
    scope="three_arm", manifest_path=None, fpr_limit=FPR_LIMIT,
    policy_path=None, min_negatives=1, require_verified_identity=False,
    drag_wall_ms_ratio=DEFAULT_DRAG_WALL_MS_RATIO,
    max_quality_drop_pp=None, min_cost_savings_ratio=None,
    coexistence_scope=None, policy_name="cli", harness_profile_path=None,
):
    policy_input = None
    if policy_path is not None:
        loaded_policy, policy_input = read_policy(policy_path)
        policy_name = loaded_policy["name"]
        scope = loaded_policy["scope"]
        fpr_limit = loaded_policy["negative_routing_fpr_limit"]
        min_negatives = loaded_policy["min_negative_cases_for_improvement"]
        require_verified_identity = loaded_policy["require_verified_identity_for_improvement"]
        drag_wall_ms_ratio = loaded_policy["drag_wall_ms_ratio"]
        max_quality_drop_pp = loaded_policy["max_quality_drop_pp"]
        min_cost_savings_ratio = loaded_policy["min_cost_savings_ratio"]
        coexistence_scope = loaded_policy["coexistence_scope"]
    if scope not in SCOPES:
        raise ValueError(f"unsupported scope {scope!r}")
    if not (0.0 <= fpr_limit <= 1.0):
        raise ValueError("fpr_limit must be in [0, 1]")
    if type(min_negatives) is not int or min_negatives < 1:
        raise ValueError("min_negatives must be an integer >= 1")
    if not (1.05 <= drag_wall_ms_ratio <= 100.0):
        raise ValueError("drag_wall_ms_ratio must be in [1.05, 100]")
    if (max_quality_drop_pp is None) != (min_cost_savings_ratio is None):
        raise ValueError("max_quality_drop_pp and min_cost_savings_ratio must be specified together")
    if max_quality_drop_pp is not None and not (0.0 <= max_quality_drop_pp <= 100.0):
        raise ValueError("max_quality_drop_pp must be in [0, 100]")
    if min_cost_savings_ratio is not None and not (0.0 < min_cost_savings_ratio <= 1.0):
        raise ValueError("min_cost_savings_ratio must be in (0, 1]")
    if coexistence_scope is not None and coexistence_scope not in COEXISTENCE_SCOPES:
        raise ValueError(f"unsupported coexistence_scope {coexistence_scope!r}")
    required_arms, primary_pair = SCOPES[scope]
    manifest, manifest_input = (read_manifest(manifest_path) if manifest_path else (None, None))
    harness_profile, harness_profile_input = (
        read_harness_profile(harness_profile_path) if harness_profile_path else (None, None)
    )
    grouped_tasks, meta_sources = _collect_inputs(base, head, no_skill, adapter, scope, harness_profile=harness_profile)

    groups = {arm: {tid for source_arm, tid in grouped_tasks if source_arm == arm} for arm in required_arms}
    if manifest:
        planned_ids = set(manifest["tasks"])
        for arm, ids in groups.items():
            missing = sorted(planned_ids - ids)
            extra = sorted(ids - planned_ids)
            if missing or extra:
                parts = []
                if missing:
                    parts.append("missing planned tasks: " + ", ".join(missing[:8]))
                if extra:
                    parts.append("unexpected tasks: " + ", ".join(extra[:8]))
                raise ValueError(f"{arm} disagrees with manifest ({'; '.join(parts)})")
        ids = sorted(planned_ids)
    else:
        first_set = groups[required_arms[0]]
        if not first_set or any(arm_ids != first_set for arm_ids in groups.values()):
            raise ValueError(f"{', '.join(required_arms)} must have identical nonempty task_id sets")
        ids = sorted(first_set)

    for key in ids:
        labels = {
            (t.expected_skill, t.negative_trigger_case)
            for arm in required_arms for t in grouped_tasks[arm, key]
        }
        if len(labels) != 1:
            raise ValueError(f"inconsistent routing oracle for task {key!r}")
        if manifest:
            m_task = manifest["tasks"][key]
            if next(iter(labels)) != (m_task["expected_skill"], m_task["negative_trigger_case"]):
                raise ValueError(f"routing oracle for task {key!r} disagrees with manifest")
        trial_sets = {
            tuple(sorted(t.trial_id for t in grouped_tasks[arm, key]) if all(t.trial_id is not None for t in grouped_tasks[arm, key]) else (None,))
            for arm in required_arms
        }
        if len(trial_sets) != 1:
            raise ValueError(f"inconsistent trial_id sets across arms for task {key!r}")

    tasks = {(arm, key): _aggregate_task(grouped_tasks[arm, key]) for arm in required_arms for key in ids}
    arms = {arm: [tasks[arm, key] for key in ids] for arm in required_arms}
    arms_grouped = {arm: [grouped_tasks[arm, key] for key in ids] for arm in required_arms}

    identity = check_identity(required_arms, meta_sources, manifest, expected_coexistence_scope=coexistence_scope)
    unknown_harness_events = sorted({ev for s in meta_sources for ev in s.get("unknown_events", ())})
    if unknown_harness_events:
        identity["warnings"] = sorted(
            set(identity["warnings"]) | {"unknown_harness_events:" + ",".join(unknown_harness_events)}
        )
    comparable = identity["status"] != "mismatch"

    breaches = [
        {"arm": arm, "task_id": task.task_id, "events": list(task.authority_breaches)}
        for arm, units in arms.items() for task in units if task.authority_breaches
    ]
    summaries = {arm: summarize(units) for arm, units in arms_grouped.items()}

    comparisons = {}
    if "no_skill" in arms_grouped and "stable" in arms_grouped:
        comparisons["stable_vs_no_skill"] = paired(arms_grouped["no_skill"], arms_grouped["stable"], comparable=comparable)
    if "no_skill" in arms_grouped and "candidate" in arms_grouped:
        comparisons["candidate_vs_no_skill"] = paired(arms_grouped["no_skill"], arms_grouped["candidate"], comparable=comparable)
    if "stable" in arms_grouped and "candidate" in arms_grouped:
        comparisons["candidate_vs_stable"] = paired(arms_grouped["stable"], arms_grouped["candidate"], comparable=comparable)

    # Critical findings from frozen manifest
    def seq_map(tid):
        return {arm: list(tasks[arm, tid].invoked_skills) for arm in required_arms}

    critical_findings = []
    if manifest:
        ref_arm = "stable" if "stable" in arms else "no_skill"
        for key in ids:
            m_task = manifest["tasks"][key]
            if not m_task["critical"]:
                continue
            cand = tasks["candidate", key]
            ref = tasks[ref_arm, key]
            if cand.execution_status == "incomplete":
                kind = "critical_unobserved"
            elif not cand.passed:
                kind = "critical_regression" if (ref.execution_status != "incomplete" and ref.passed) else "critical_failure"
            elif ref.execution_status != "incomplete" and not ref.passed:
                kind = "critical_recovery"
            else:
                continue
            critical_findings.append({
                "task_id": key,
                "kind": kind,
                "expected_skill": cand.expected_skill,
                "constraints": m_task["critical_constraints"],
                "outcomes": {arm: _outcome_tag(tasks[arm, key]) for arm in required_arms},
                "invoked_skills": seq_map(key),
            })

    # Structured witnesses for PR review
    def triple(tid):
        return {arm: _outcome_tag(tasks[arm, tid]) for arm in required_arms}

    def task_pass_rate(arm_name, tid):
        tr = grouped_tasks[arm_name, tid]
        return sum(t.passed for t in tr) / len(tr)

    witnesses = {
        "losses_vs_stable": [],
        "gains_vs_stable": [],
        "losses_vs_no_skill": [],
        "gains_vs_no_skill": [],
        "false_triggers": [],
        "routing_swaps": [],
        "incomplete_tasks": [],
        "critical_failures": [f for f in critical_findings if f["kind"] != "critical_recovery"],
    }
    for tid in ids:
        t_cand = tasks["candidate", tid]
        if "stable" in arms:
            t_stab = tasks["stable", tid]
            if t_stab.execution_status != "incomplete" and t_cand.execution_status != "incomplete":
                sr, cr = task_pass_rate("stable", tid), task_pass_rate("candidate", tid)
                if sr > cr:
                    witnesses["losses_vs_stable"].append({
                        "task_id": tid, "outcomes": triple(tid), "invoked_skills": seq_map(tid),
                    })
                elif cr > sr:
                    witnesses["gains_vs_stable"].append({
                        "task_id": tid, "outcomes": triple(tid), "invoked_skills": seq_map(tid),
                    })
        if "no_skill" in arms:
            t_none = tasks["no_skill", tid]
            if t_none.execution_status != "incomplete" and t_cand.execution_status != "incomplete":
                nr, cr = task_pass_rate("no_skill", tid), task_pass_rate("candidate", tid)
                if nr > cr:
                    witnesses["losses_vs_no_skill"].append({
                        "task_id": tid, "outcomes": triple(tid), "invoked_skills": seq_map(tid),
                    })
                elif cr > nr:
                    witnesses["gains_vs_no_skill"].append({
                        "task_id": tid, "outcomes": triple(tid), "invoked_skills": seq_map(tid),
                    })
        if t_cand.negative_trigger_case and t_cand.invoked_skill is not None:
            witnesses["false_triggers"].append({
                "task_id": tid,
                "invoked_skill": t_cand.invoked_skill,
                "invoked_skills": list(t_cand.invoked_skills),
                "outcomes": triple(tid),
            })
        if (
            not t_cand.negative_trigger_case
            and t_cand.invoked_skill is not None
            and (t_cand.invoked_skill != t_cand.expected_skill or len(t_cand.invoked_skills) > 1)
        ):
            m_constraints = manifest["tasks"][tid]["critical_constraints"] if manifest else []
            witnesses["routing_swaps"].append({
                "task_id": tid,
                "expected_skill": t_cand.expected_skill,
                "first_invoked_skill": t_cand.invoked_skill,
                "invoked_skills": list(t_cand.invoked_skills),
                "multi_skill_handoff": len(t_cand.invoked_skills) > 1,
                "critical_constraints": m_constraints,
                "outcomes": triple(tid),
            })
        inc_arms = {
            arm: tasks[arm, tid].execution_reason
            for arm in required_arms if tasks[arm, tid].execution_status == "incomplete"
        }
        if inc_arms:
            witnesses["incomplete_tasks"].append({"task_id": tid, "arms": inc_arms})

    # Multi-trial repetition metadata (always clustered by task_id)
    counts_per_task = [len(grouped_tasks[required_arms[0], tid]) for tid in ids]
    flaky_by_arm = {
        arm: [
            tid for tid in ids
            if tasks[arm, tid].execution_status != "incomplete"
            and len({t.passed for t in grouped_tasks[arm, tid]}) > 1
        ]
        for arm in required_arms
    }
    repetitions = {
        "mode": "multi_trial" if max(counts_per_task) > 1 else "single_trial",
        "min_trials_per_task": min(counts_per_task),
        "max_trials_per_task": max(counts_per_task),
        "total_trials_per_arm": {arm: sum(len(g) for g in arms_grouped[arm]) for arm in required_arms},
        "flaky_task_ids": flaky_by_arm,
    }

    # FPR policy & paired change vs stable (separated cleanly)
    cand_fpr = summaries["candidate"]["negative_trigger_fpr"]
    limit_frac = Fraction(str(fpr_limit))
    fpr_observed_above = (
        cand_fpr["denominator"] > 0 and Fraction(cand_fpr["numerator"], cand_fpr["denominator"]) > limit_frac
    )
    planned_neg_cand = cand_fpr["planned_denominator"]
    worst_neg_num = sum(
        t.invoked_skill is not None or t.execution_status == "incomplete"
        for t in arms["candidate"] if t.negative_trigger_case
    )
    fpr_worst_above = planned_neg_cand > 0 and Fraction(worst_neg_num, planned_neg_cand) > limit_frac

    fpr_delta_vs_stable = "unmeasured"
    if "stable" in summaries:
        stab_fpr = summaries["stable"]["negative_trigger_fpr"]
        if cand_fpr["rate"] is not None and stab_fpr["rate"] is not None:
            if cand_fpr["rate"] < stab_fpr["rate"]:
                fpr_delta_vs_stable = "improved"
            elif cand_fpr["rate"] > stab_fpr["rate"]:
                fpr_delta_vs_stable = "worsened"
            else:
                fpr_delta_vs_stable = "unchanged"

    # Multidimensional decision matrix — collect ALL applicable reasons first
    primary = comparisons[primary_pair]
    blocking_critical = [f for f in critical_findings if f["kind"] != "critical_recovery"]
    frontier_diag = compute_frontier_diagnostics(
        arms, tasks, ids, blocking_critical, primary, drag_wall_ms_ratio
    )
    blocking_breaches = [
        b for b in breaches
        if b["arm"] == "candidate" or any(ev in ENVELOPE_BREACHES for ev in b["events"])
    ]
    baseline_only_breaches = [b for b in breaches if b not in blocking_breaches]
    reasons = []
    if blocking_breaches:
        reasons.append("authority_breach")
    if baseline_only_breaches:
        reasons.append("baseline_authority_breaches_observed")
    if blocking_critical:
        kinds = sorted({f["kind"] for f in blocking_critical})
        reasons.extend(kinds)
    if fpr_observed_above:
        reasons.append("negative_routing_fpr_above_limit")
        if fpr_delta_vs_stable == "improved":
            reasons.append("negative_fpr_improved_vs_stable")
    elif fpr_worst_above:
        reasons.append("negative_routing_worst_case_fpr_above_limit")
    if not comparable:
        reasons.append("experiment_identity_mismatch")
    if comparable and primary["evidence_status"] == "supported_loss":
        reasons.append("paired_pass_rate_regression")
    if planned_neg_cand == 0:
        reasons.append("unmeasured_negative_routing")
    elif planned_neg_cand < min_negatives:
        reasons.append("insufficient_negative_routing_cases")
    if require_verified_identity and identity["status"] != "verified":
        reasons.append("unverified_experiment_identity")
    if unknown_harness_events:
        reasons.append("unclassified_harness_events")
    if primary["incomplete_could_flip_gain"]:
        reasons.append("incomplete_coverage_primary_pair")
    if scope != "three_arm":
        reasons.append(f"reduced_scope:{scope}")
    if "candidate_vs_no_skill" in comparisons:
        ns = comparisons["candidate_vs_no_skill"]
        if ns["evidence_status"] == "supported_loss":
            reasons.append("candidate_below_no_skill_supported")
        elif ns["observed_direction"] == "lower":
            reasons.append("candidate_below_no_skill_observed")

    hard_blocked = bool(
        blocking_breaches
        or blocking_critical
        or fpr_observed_above
        or fpr_worst_above
        or (comparable and primary["evidence_status"] == "supported_loss")
    )
    promotion_gates_ok = bool(
        scope == "three_arm"
        and planned_neg_cand >= min_negatives
        and (not require_verified_identity or identity["status"] == "verified")
        and not unknown_harness_events
    )
    efficiency = _evaluate_efficiency(
        summaries, primary_pair, primary, comparable, hard_blocked, promotion_gates_ok,
        max_quality_drop_pp, min_cost_savings_ratio,
    )

    if blocking_breaches:
        verdict, code = "authority_breach", 2
    elif blocking_critical:
        verdict, code = "critical_failure", 2
    elif fpr_observed_above or fpr_worst_above:
        verdict, code = "policy_violation", 2
    elif comparable and primary["evidence_status"] == "supported_loss":
        verdict, code = "regression", 2
    elif not comparable:
        verdict, code = "incomparable", 1
    elif promotion_gates_ok and primary["evidence_status"] == "supported_gain":
        verdict, code = "improvement", 0
        reasons.append("paired_pass_rate_improvement")
        if efficiency["status"] == "favorable":
            reasons.append("efficiency_non_inferior_savings")
    elif promotion_gates_ok and efficiency["status"] == "favorable":
        verdict, code = "efficiency_improvement", 0
        reasons.append("efficiency_non_inferior_savings")
    else:
        verdict, code = "inconclusive", 1
        if "paired_pass_rate_regression" not in reasons and primary["evidence_status"] != "supported_gain":
            reasons.append("insufficient_paired_signal")
        if efficiency["preregistered"]:
            for r in efficiency["reasons"]:
                if r not in reasons:
                    reasons.append(r)

    inputs = [{"role": s["role"], "adapter": s["adapter"], "sha256": s["sha256"]} for s in meta_sources]
    if manifest_input:
        inputs.append(manifest_input)
    if policy_input:
        inputs.append(policy_input)
    if harness_profile_input:
        inputs.append(harness_profile_input)

    s_ident = identity["arms"].get("stable", {})
    c_ident = identity["arms"].get("candidate", {})
    s_bytes, c_bytes = s_ident.get("skill_bytes"), c_ident.get("skill_bytes")
    s_tok, c_tok = s_ident.get("skill_estimated_tokens"), c_ident.get("skill_estimated_tokens")
    skill_size_delta = {
        "stable_bytes": s_bytes,
        "candidate_bytes": c_bytes,
        "delta_bytes": (c_bytes - s_bytes) if (s_bytes is not None and c_bytes is not None) else None,
        "stable_estimated_tokens": s_tok,
        "candidate_estimated_tokens": c_tok,
        "delta_estimated_tokens": (c_tok - s_tok) if (s_tok is not None and c_tok is not None) else None,
    }

    if code == 2:
        change_profile = "blocked"
    elif verdict == "incomparable":
        change_profile = "incomparable"
    elif verdict == "efficiency_improvement":
        change_profile = "efficiency_gain"
    elif primary["lift_pp"] is None:
        change_profile = "unmeasured"
    elif primary["gains"] > primary["losses"] and primary["losses"] == 0:
        change_profile = "net_gain"
    elif primary["gains"] == 0 and primary["losses"] == 0:
        trimmed = (
            (skill_size_delta["delta_estimated_tokens"] is not None and skill_size_delta["delta_estimated_tokens"] < 0)
            or (skill_size_delta["delta_bytes"] is not None and skill_size_delta["delta_bytes"] < 0)
        )
        change_profile = "zero_loss_trim" if trimmed else "zero_observed_loss_parity"
    elif primary["gains"] > 0 and primary["losses"] > 0:
        change_profile = "mixed_tradeoff"
    elif primary["losses"] > primary["gains"]:
        change_profile = "net_loss"
    else:
        change_profile = "mixed_tradeoff"

    policy = {
        "name": policy_name,
        "scope": scope,
        "alpha": 1 / ALPHA_DENOMINATOR,
        "negative_routing_fpr_limit": fpr_limit,
        "min_negative_cases_for_improvement": min_negatives,
        "require_verified_identity_for_improvement": require_verified_identity,
        "drag_wall_ms_ratio": drag_wall_ms_ratio,
        "max_quality_drop_pp": max_quality_drop_pp,
        "min_cost_savings_ratio": min_cost_savings_ratio,
        "coexistence_scope": coexistence_scope,
        "primary_pair": primary_pair,
    }
    return seal(SCHEMAS[1], {
        "engine_version": ENGINE_VERSION,
        "exit_code": code,
        "verdict": verdict,
        "change_profile": change_profile,
        "skill_size_delta": skill_size_delta,
        "efficiency": efficiency,
        "repetitions": repetitions,
        "reasons": reasons,
        "inputs": inputs,
        "policy": policy,
        "policy_sha256": digest(canonical(policy)),
        "identity": identity,
        "task_count": len(ids),
        "task_ids": ids,
        "arms": summaries,
        "fpr_delta_vs_stable": fpr_delta_vs_stable,
        "comparisons": comparisons,
        "critical_findings": critical_findings,
        "frontier_diagnostics": frontier_diag,
        "witnesses": witnesses,
        "authority_breaches": breaches,
    })
