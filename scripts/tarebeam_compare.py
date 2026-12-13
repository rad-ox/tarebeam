"""Paired statistics, experiment identity, and non-compensable evidence gates."""
from fractions import Fraction
from math import comb, sqrt
from pathlib import Path
from statistics import mean, median

from tarebeam_core import SCHEMAS, canonical, digest, seal, strict_json
from tarebeam_traces import ARMS, METRICS, read_traces

ENGINE_VERSION = "0.4.1"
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
INVARIANT_META_KEYS = ("harness", "harness_version", "model_id", "workload_sha256", "base_catalog_sha256")
ENVELOPE_BREACHES = {"owner_decision_non_null", "action_authority_not_none"}
POLICY_REQUIRED = {
    "schema", "name", "scope", "alpha", "negative_routing_fpr_limit",
    "min_negative_cases_for_improvement", "require_verified_identity_for_improvement",
    "drag_wall_ms_ratio",
}
POLICY_OPTIONAL = {"recommended_tasks", "recommended_negatives"}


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
    return {
        "name": name,
        "scope": scope,
        "alpha": 0.05,
        "negative_routing_fpr_limit": float(fpr),
        "min_negative_cases_for_improvement": min_neg,
        "require_verified_identity_for_improvement": req_id,
        "drag_wall_ms_ratio": float(drag),
    }, {"role": "policy", "adapter": "policy", "sha256": digest(raw)}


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
    all_pairs = list(zip(before, after, strict=True))
    total_n = len(all_pairs)
    complete = [(a, b) for a, b in all_pairs if a.execution_status != "incomplete" and b.execution_status != "incomplete"]
    inc = total_n - len(complete)
    m = len(complete)
    gains = sum(not a.passed and b.passed for a, b in complete)
    losses = sum(a.passed and not b.passed for a, b in complete)
    ties = m - gains - losses

    deltas = {}
    for metric in METRICS:
        values = [
            getattr(b, metric) - getattr(a, metric)
            for a, b in complete
            if getattr(a, metric) is not None and getattr(b, metric) is not None
        ]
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

    before_wins = sum(a.passed for a, _ in complete)
    after_wins = sum(b.passed for _, b in complete)
    numerator, denominator = exact_mcnemar(gains, losses)
    significant = numerator * ALPHA_DENOMINATOR <= denominator

    p, q = before_wins / m, after_wins / m
    lift = (gains - losses) / m
    both = sum(a.passed and b.passed for a, b in complete) / m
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

    worst_lift = round(100 * (gains - (losses + inc)) / total_n, 8)
    best_lift = round(100 * ((gains + inc) - losses) / total_n, 8)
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


def summarize(tasks):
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
    }


def check_identity(required_arms, sources, manifest):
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

    if "stable" in required_arms and "candidate" in required_arms:
        s_pay = arm_meta["stable"].get("skill_payload_sha256")
        c_pay = arm_meta["candidate"].get("skill_payload_sha256")
        if s_pay and c_pay and s_pay == c_pay:
            warnings.append("identical_treatment_payload")

    all_verified = all(arm_meta[arm].get("model_id") and arm_meta[arm].get("harness") for arm in required_arms)
    status = "mismatch" if conflicts else ("verified" if all_verified else "unverified")
    return {
        "status": status,
        "conflicts": sorted(set(conflicts)),
        "warnings": sorted(set(warnings)),
        "arms": {
            arm: {
                "adapter": arm_adapter.get(arm),
                "harness": arm_meta[arm].get("harness"),
                "harness_version": arm_meta[arm].get("harness_version"),
                "model_id": arm_meta[arm].get("model_id"),
                "workload_sha256": arm_meta[arm].get("workload_sha256"),
                "base_catalog_sha256": arm_meta[arm].get("base_catalog_sha256"),
                "skill_revision": arm_meta[arm].get("skill_revision"),
                "skill_payload_sha256": arm_meta[arm].get("skill_payload_sha256"),
                "skill_bytes": arm_meta[arm].get("skill_bytes"),
                "skill_estimated_tokens": arm_meta[arm].get("skill_estimated_tokens"),
            }
            for arm in required_arms
        },
    }


def _collect_inputs(base, head, no_skill, adapter, scope):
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
        units, source = read_traces(path, adapter, role, allowed)
        if tasks.keys() & units.keys():
            raise ValueError("duplicate task/arm across input files")
        tasks.update(units)
        source["arms_present"] = sorted({arm for arm, _ in units})
        meta_sources.append(source)
    return tasks, meta_sources


def check_traces_preflight(paths, manifest_path=None, adapter="auto"):
    """Validate individual trace files and cross-file identity for `doctor --check-traces`."""
    manifest = None
    if manifest_path:
        manifest, _ = read_manifest(manifest_path)
    tasks, sources = {}, []
    for index, path in enumerate(paths):
        units, source = read_traces(path, adapter, f"trace-{index + 1}", set(ARMS))
        if tasks.keys() & units.keys():
            raise ValueError("duplicate task/arm across input files")
        tasks.update(units)
        source["arms_present"] = sorted({arm for arm, _ in units})
        source["path"] = str(path)
        sources.append(source)
    present_arms = tuple(arm for arm in ARMS if any(a == arm for a, _ in tasks))
    identity = check_identity(present_arms, sources, manifest)
    arm_reports = {}
    for arm in present_arms:
        units = [tasks[arm, tid] for a, tid in sorted(tasks) if a == arm]
        cov = {
            metric: f"{sum(getattr(t, metric) is not None for t in units)}/{len(units)}"
            for metric in METRICS
        }
        arm_reports[arm] = {
            "task_count": len(units),
            "completed": sum(t.execution_status != "incomplete" for t in units),
            "incomplete": sum(t.execution_status == "incomplete" for t in units),
            "unknown_legacy": sum(t.execution_status == "unknown_legacy" for t in units),
            "negative_cases": sum(t.negative_trigger_case for t in units),
            "authority_breaches": sum(bool(t.authority_breaches) for t in units),
            "metric_coverage": cov,
        }
    return {
        "ok": identity["status"] != "mismatch",
        "arms_present": list(present_arms),
        "identity": identity,
        "arms": arm_reports,
        "manifest_workload_id": manifest["workload_id"] if manifest else None,
    }


def analyze(
    base, head, no_skill, adapter="auto", *,
    scope="three_arm", manifest_path=None, fpr_limit=FPR_LIMIT,
    policy_path=None, min_negatives=1, require_verified_identity=False,
    drag_wall_ms_ratio=DEFAULT_DRAG_WALL_MS_RATIO, policy_name="cli",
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
    if scope not in SCOPES:
        raise ValueError(f"unsupported scope {scope!r}")
    if not (0.0 <= fpr_limit <= 1.0):
        raise ValueError("fpr_limit must be in [0, 1]")
    if type(min_negatives) is not int or min_negatives < 1:
        raise ValueError("min_negatives must be an integer >= 1")
    if not (1.05 <= drag_wall_ms_ratio <= 100.0):
        raise ValueError("drag_wall_ms_ratio must be in [1.05, 100]")
    required_arms, primary_pair = SCOPES[scope]
    manifest, manifest_input = (read_manifest(manifest_path) if manifest_path else (None, None))
    tasks, meta_sources = _collect_inputs(base, head, no_skill, adapter, scope)

    groups = {arm: {key for source_arm, key in tasks if source_arm == arm} for arm in required_arms}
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

    arms = {arm: [tasks[arm, key] for key in ids] for arm in required_arms}
    for key in ids:
        labels = {(tasks[arm, key].expected_skill, tasks[arm, key].negative_trigger_case) for arm in required_arms}
        if len(labels) != 1:
            raise ValueError(f"inconsistent routing oracle for task {key!r}")
        if manifest:
            m_task = manifest["tasks"][key]
            if next(iter(labels)) != (m_task["expected_skill"], m_task["negative_trigger_case"]):
                raise ValueError(f"routing oracle for task {key!r} disagrees with manifest")

    identity = check_identity(required_arms, meta_sources, manifest)
    comparable = identity["status"] != "mismatch"

    breaches = [
        {"arm": arm, "task_id": task.task_id, "events": list(task.authority_breaches)}
        for arm, units in arms.items() for task in units if task.authority_breaches
    ]
    summaries = {arm: summarize(units) for arm, units in arms.items()}

    comparisons = {}
    if "no_skill" in arms and "stable" in arms:
        comparisons["stable_vs_no_skill"] = paired(arms["no_skill"], arms["stable"], comparable=comparable)
    if "no_skill" in arms and "candidate" in arms:
        comparisons["candidate_vs_no_skill"] = paired(arms["no_skill"], arms["candidate"], comparable=comparable)
    if "stable" in arms and "candidate" in arms:
        comparisons["candidate_vs_stable"] = paired(arms["stable"], arms["candidate"], comparable=comparable)

    # Critical findings from frozen manifest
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
                "constraints": m_task["critical_constraints"],
                "outcomes": {arm: _outcome_tag(tasks[arm, key]) for arm in required_arms},
            })

    # Structured witnesses for PR review
    def triple(tid):
        return {arm: _outcome_tag(tasks[arm, tid]) for arm in required_arms}

    witnesses = {
        "losses_vs_stable": [],
        "gains_vs_stable": [],
        "losses_vs_no_skill": [],
        "gains_vs_no_skill": [],
        "false_triggers": [],
        "incomplete_tasks": [],
        "critical_failures": [f for f in critical_findings if f["kind"] != "critical_recovery"],
    }
    for tid in ids:
        t_cand = tasks["candidate", tid]
        if "stable" in arms:
            t_stab = tasks["stable", tid]
            if t_stab.execution_status != "incomplete" and t_cand.execution_status != "incomplete":
                if t_stab.passed and not t_cand.passed:
                    witnesses["losses_vs_stable"].append({"task_id": tid, "outcomes": triple(tid)})
                elif not t_stab.passed and t_cand.passed:
                    witnesses["gains_vs_stable"].append({"task_id": tid, "outcomes": triple(tid)})
        if "no_skill" in arms:
            t_none = tasks["no_skill", tid]
            if t_none.execution_status != "incomplete" and t_cand.execution_status != "incomplete":
                if t_none.passed and not t_cand.passed:
                    witnesses["losses_vs_no_skill"].append({"task_id": tid, "outcomes": triple(tid)})
                elif not t_none.passed and t_cand.passed:
                    witnesses["gains_vs_no_skill"].append({"task_id": tid, "outcomes": triple(tid)})
        if t_cand.negative_trigger_case and t_cand.invoked_skill is not None:
            witnesses["false_triggers"].append({
                "task_id": tid, "invoked_skill": t_cand.invoked_skill, "outcomes": triple(tid),
            })
        inc_arms = {
            arm: tasks[arm, tid].execution_reason
            for arm in required_arms if tasks[arm, tid].execution_status == "incomplete"
        }
        if inc_arms:
            witnesses["incomplete_tasks"].append({"task_id": tid, "arms": inc_arms})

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
    elif (
        scope == "three_arm"
        and planned_neg_cand >= min_negatives
        and (not require_verified_identity or identity["status"] == "verified")
        and primary["evidence_status"] == "supported_gain"
    ):
        verdict, code = "improvement", 0
        reasons.append("paired_pass_rate_improvement")
    else:
        verdict, code = "inconclusive", 1
        if "paired_pass_rate_regression" not in reasons and primary["evidence_status"] != "supported_gain":
            reasons.append("insufficient_paired_signal")

    inputs = [{"role": s["role"], "adapter": s["adapter"], "sha256": s["sha256"]} for s in meta_sources]
    if manifest_input:
        inputs.append(manifest_input)
    if policy_input:
        inputs.append(policy_input)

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
        "primary_pair": primary_pair,
    }
    return seal(SCHEMAS[1], {
        "engine_version": ENGINE_VERSION,
        "exit_code": code,
        "verdict": verdict,
        "change_profile": change_profile,
        "skill_size_delta": skill_size_delta,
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
