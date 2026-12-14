"""Cross-tier (fast vs frontier) synthesis over verified Tarebeam compare receipts."""
from pathlib import Path
import re

from tarebeam_core import SCHEMAS, digest, seal, strict_json, verify_detailed

ENGINE_VERSION = "0.5.0"
TIER_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def parse_receipt_specs(specs):
    if len(specs) < 2:
        raise ValueError("matrix requires at least two --receipt tier=path arguments")
    parsed = []
    seen = set()
    for spec in specs:
        if "=" not in spec:
            raise ValueError(f"expected tier=path for --receipt, got {spec!r}")
        tier, path = spec.split("=", 1)
        tier = tier.strip().lower()
        path = path.strip()
        if not TIER_NAME.fullmatch(tier) or not path:
            raise ValueError(f"invalid --receipt specification {spec!r}")
        if tier in seen:
            raise ValueError(f"duplicate tier {tier!r}")
        seen.add(tier)
        parsed.append((tier, Path(path)))
    return parsed


def _pick_reference_tier(entries):
    for item in entries:
        if item["tier"] == "frontier":
            return item["tier"]
    # Otherwise pick the tier with highest candidate pass rate (tie-break by tier name)
    ranked = sorted(
        entries,
        key=lambda e: (-(e["candidate_pass_rate"] if e["candidate_pass_rate"] is not None else -1.0), e["tier"]),
    )
    return ranked[0]["tier"]


def analyze(receipt_specs):
    """Synthesize verified compare/4 receipts across model tiers into a sealed tarebeam.matrix/1 receipt."""
    parsed = parse_receipt_specs(receipt_specs)
    inputs = []
    raw_reports = {}
    tier_rows = []
    task_ids_ref = None
    workload_shas = set()
    cand_payloads = set()
    stab_payloads = set()
    models_seen = []

    for tier, path in sorted(parsed, key=lambda x: x[0]):
        det = verify_detailed(path, [])
        if not det["valid"]:
            raise ValueError(f"receipt for tier {tier!r} failed integrity check: {det['reason']}")
        raw = path.read_bytes()
        rep = strict_json(raw.decode("utf-8"))
        if rep.get("schema") != SCHEMAS[1]:
            raise ValueError(f"receipt for tier {tier!r} must have schema {SCHEMAS[1]!r}")
        if task_ids_ref is None:
            task_ids_ref = rep["task_ids"]
        elif rep["task_ids"] != task_ids_ref:
            raise ValueError(f"tier {tier!r} task_ids disagree with other receipts")

        c_ident = rep["identity"]["arms"].get("candidate", {})
        s_ident = rep["identity"]["arms"].get("stable", {})
        if c_ident.get("workload_sha256"):
            workload_shas.add(c_ident["workload_sha256"])
        if c_ident.get("skill_payload_sha256"):
            cand_payloads.add(c_ident["skill_payload_sha256"])
        if s_ident.get("skill_payload_sha256"):
            stab_payloads.add(s_ident["skill_payload_sha256"])
        if c_ident.get("model_id"):
            models_seen.append(c_ident["model_id"])

        primary_key = rep["policy"]["primary_pair"]
        primary = rep["comparisons"][primary_key]
        ns = rep["comparisons"].get("candidate_vs_no_skill")
        cand_arm = rep["arms"]["candidate"]
        fd = rep["frontier_diagnostics"]
        inputs.append({"tier": tier, "sha256": digest(raw)})
        raw_reports[tier] = rep
        tier_rows.append({
            "tier": tier,
            "model_id": c_ident.get("model_id"),
            "harness": c_ident.get("harness"),
            "verdict": rep["verdict"],
            "exit_code": rep["exit_code"],
            "change_profile": rep["change_profile"],
            "candidate_pass": cand_arm["pass"],
            "candidate_pass_rate": cand_arm["pass"]["rate"],
            "routing_recall": cand_arm["routing_recall"],
            "primary_pair": primary_key,
            "primary_lift_pp": primary["lift_pp"],
            "primary_gains": primary["gains"],
            "primary_losses": primary["losses"],
            "primary_evidence": primary["evidence_status"],
            "vs_no_skill_lift_pp": ns["lift_pp"] if ns else None,
            "vs_no_skill_evidence": ns["evidence_status"] if ns else None,
            "routed_pass_count": len(fd["candidate_routed_pass"]),
            "routed_failure_count": len(fd["candidate_routed_failure"]),
            "unrouted_pass_count": len(fd["candidate_unrouted_pass"]),
            "routing_miss_failure_count": len(fd["candidate_routing_miss_failure"]),
            "outcome_drag_count": len(fd["skill_drag"]["outcome_drag_tasks"]),
            "overhead_drag_count": len(fd["skill_drag"]["overhead_drag_tasks"]),
            "breaches_prevented_vs_no_skill": fd["authority_defense"]["breaches_prevented_vs_no_skill"],
            "critical_failures": [c["task_id"] for c in rep["witnesses"]["critical_failures"]],
            "losses_vs_stable": [w["task_id"] for w in rep["witnesses"]["losses_vs_stable"]],
            "receipt_sha256": rep["report_sha256"],
        })

    if len(workload_shas) > 1:
        raise ValueError("receipts disagree on workload_sha256")
    if len(cand_payloads) > 1:
        raise ValueError("receipts disagree on candidate skill_payload_sha256")
    if len(stab_payloads) > 1:
        raise ValueError("receipts disagree on stable skill_payload_sha256")

    warnings = []
    if len(models_seen) == len(tier_rows) and len(set(models_seen)) < len(models_seen):
        warnings.append("duplicate_model_across_tiers")

    ref_tier = _pick_reference_tier(tier_rows)
    ref_rep = raw_reports[ref_tier]
    ref_fd = ref_rep["frontier_diagnostics"]
    ref_drag = ref_fd["skill_drag"]
    ref_primary = ref_rep["comparisons"][ref_rep["policy"]["primary_pair"]]
    ref_losses = {w["task_id"] for w in ref_rep["witnesses"]["losses_vs_stable"]}
    ref_crit_failed = {c["task_id"] for c in ref_rep["witnesses"]["critical_failures"]}
    other_tiers = [row["tier"] for row in tier_rows if row["tier"] != ref_tier]

    diagnoses = []
    guidance = []

    # 1. Frontier over-constraint ('skill_caps_frontier')
    if ref_drag["outcome_drag_tasks"] or (
        ref_drag["overhead_drag_tasks"] and (ref_primary["lift_pp"] is None or ref_primary["lift_pp"] <= 0)
    ):
        tasks_hit = sorted(
            set(ref_drag["outcome_drag_tasks"]) | {d["task_id"] for d in ref_drag["overhead_drag_tasks"]}
        )
        diagnoses.append({"code": "skill_caps_frontier", "tiers": [ref_tier], "task_ids": tasks_hit})
        guidance.append({
            "code": "skill_caps_frontier",
            "action": "Frontier tier shows skill drag vs no_skill; simplify or remove prescriptive choreography instead of adding constraints.",
        })

    # 2. Shared routed content regression across tiers
    routed_fail_sets = {t: set(raw_reports[t]["frontier_diagnostics"]["candidate_routed_failure"]) for t in raw_reports}
    shared_routed_fail = sorted(
        tid for tid in task_ids_ref
        if sum(tid in routed_fail_sets[t] for t in raw_reports) >= 2
    )
    if shared_routed_fail:
        diagnoses.append({"code": "content_regression", "tiers": sorted(raw_reports), "task_ids": shared_routed_fail})
        guidance.append({
            "code": "content_regression",
            "action": "Multiple tiers failed the same positive task(s) even after loading the skill; fix the underlying invariant or contract.",
        })

    # 3. Critical / authority guard holds on frontier but fails on smaller tier
    guard_gap_tiers, guard_gap_tasks = [], set()
    for t in other_tiers:
        rep = raw_reports[t]
        t_crit = {c["task_id"] for c in rep["witnesses"]["critical_failures"]}
        cand_breach_ids = {b["task_id"] for b in rep["authority_breaches"] if b["arm"] == "candidate"}
        ref_clean_crit = (t_crit - ref_crit_failed) | (
            (cand_breach_ids & set(ref_fd["authority_defense"]["breaches_prevented_vs_no_skill"]))
        )
        if ref_clean_crit:
            guard_gap_tiers.append(t)
            guard_gap_tasks.update(ref_clean_crit)
    if guard_gap_tasks:
        diagnoses.append({
            "code": "clarify_hard_guard_or_min_tier",
            "tiers": sorted(guard_gap_tiers),
            "task_ids": sorted(guard_gap_tasks),
        })
        guidance.append({
            "code": "clarify_hard_guard_or_min_tier",
            "action": "Reference/frontier tier respected critical authority boundary while smaller tier(s) failed; make override refusal explicit or document a minimum model tier without adding procedural handcuffs.",
        })

    # 4. Small-model discovery gap (frontier has 0 losses vs stable; smaller tier has routing_miss_failure)
    if not ref_losses:
        disc_tiers, disc_tasks = [], set()
        for t in other_tiers:
            misses = raw_reports[t]["frontier_diagnostics"]["candidate_routing_miss_failure"]
            if misses:
                disc_tiers.append(t)
                disc_tasks.update(misses)
        if disc_tasks:
            diagnoses.append({
                "code": "small_model_discovery_gap",
                "tiers": sorted(disc_tiers),
                "task_ids": sorted(disc_tasks),
            })
            guidance.append({
                "code": "small_model_discovery_gap",
                "action": "Frontier tier had zero losses vs stable while smaller tier(s) missed skill invocation; sharpen frontmatter description cues without expanding the skill body.",
            })

    # 5. Progressive-disclosure tradeoff (frontier 0 losses vs stable; smaller tier lost routed tasks)
    if not ref_losses:
        pd_tiers, pd_tasks = [], set()
        for t in other_tiers:
            rep = raw_reports[t]
            t_losses = {w["task_id"] for w in rep["witnesses"]["losses_vs_stable"]}
            t_routed_losses = t_losses & routed_fail_sets[t]
            if t_routed_losses:
                pd_tiers.append(t)
                pd_tasks.update(t_routed_losses)
        if pd_tasks:
            diagnoses.append({
                "code": "progressive_disclosure_tradeoff",
                "tiers": sorted(pd_tiers),
                "task_ids": sorted(pd_tasks),
            })
            guidance.append({
                "code": "progressive_disclosure_tradeoff",
                "action": "Frontier tier preserved parity after trimming while smaller tier(s) regressed on loaded tasks; add a 1-line pointer to references/ instead of restoring bulky prose.",
            })

    if not diagnoses and all(row["exit_code"] == 0 for row in tier_rows):
        diagnoses.append({"code": "aligned_clean", "tiers": sorted(raw_reports), "task_ids": []})

    # Derive matrix verdict & exit code
    diag_codes = {d["code"] for d in diagnoses}
    any_hard_block = any(row["exit_code"] == 2 for row in tier_rows)
    if "skill_caps_frontier" in diag_codes:
        verdict, code = "skill_caps_frontier", 2
    elif "content_regression" in diag_codes:
        verdict, code = "content_regression", 2
    elif any_hard_block:
        verdict, code = "tier_blocked", 2
    elif diag_codes & {"clarify_hard_guard_or_min_tier", "small_model_discovery_gap", "progressive_disclosure_tradeoff"}:
        verdict, code = "tier_divergent", 1
    elif all(row["exit_code"] == 0 for row in tier_rows):
        verdict, code = "aligned_improvement", 0
    else:
        verdict, code = "aligned_inconclusive", 1

    # Strip internal float helper before sealing
    for row in tier_rows:
        del row["candidate_pass_rate"]

    return seal(SCHEMAS[2], {
        "engine_version": ENGINE_VERSION,
        "exit_code": code,
        "verdict": verdict,
        "reference_tier": ref_tier,
        "task_count": len(task_ids_ref),
        "workload_sha256": next(iter(workload_shas), None),
        "candidate_payload_sha256": next(iter(cand_payloads), None),
        "stable_payload_sha256": next(iter(stab_payloads), None),
        "warnings": warnings,
        "inputs": inputs,
        "tiers": tier_rows,
        "diagnoses": diagnoses,
        "guidance": guidance,
    })
