"""Offline analysis, structured verification, and receipt primitives."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

AUTHORITY = {"owner_decision": None, "action_authority": "none"}
SCHEMAS = ("tarebeam.inspect/2", "tarebeam.compare/4", "tarebeam.matrix/1")
PREVIOUS_SCHEMAS = ("tarebeam.inspect/1", "tarebeam.compare/1", "tarebeam.compare/2", "tarebeam.compare/3")
LEGACY_SCHEMAS = ("skilltally.inspect/1", "skilltally.compare/1")
COMPARE_CODES = {
    "improvement": 0,
    "efficiency_improvement": 0,
    "inconclusive": 1,
    "incomparable": 1,
    "regression": 2,
    "policy_violation": 2,
    "critical_failure": 2,
    "authority_breach": 2,
}
MATRIX_CODES = {
    "aligned_improvement": 0,
    "aligned_inconclusive": 1,
    "tier_divergent": 1,
    "tier_blocked": 2,
    "content_regression": 2,
    "skill_caps_frontier": 2,
}


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def pretty(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False)


def strict_json(text):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    def reject(value):
        raise ValueError(f"non-finite JSON value {value}")

    def floating(value):
        from math import isfinite
        number = float(value)
        if not isfinite(number):
            reject(value)
        return number

    return json.loads(text, object_pairs_hook=unique, parse_constant=reject, parse_float=floating)


def seal(schema, payload):
    report = {"schema": schema, **AUTHORITY, **payload}
    return {**report, "report_sha256": digest(canonical(report))}


def _completeness(report):
    if report.get("schema") != SCHEMAS[1]:
        return "complete"
    arms = report.get("arms", {})
    if not isinstance(arms, dict) or not arms:
        return "unknown"
    any_inc = any(
        isinstance(a, dict) and isinstance(a.get("execution"), dict) and a["execution"].get("incomplete", 0) > 0
        for a in arms.values()
    )
    any_legacy = any(
        isinstance(a, dict) and isinstance(a.get("execution"), dict) and a["execution"].get("unknown_legacy", 0) > 0
        for a in arms.values()
    )
    if any_inc:
        return "partial"
    if any_legacy:
        return "unknown"
    return "complete"


def verify_detailed(path, inputs):
    result = {
        "valid": False,
        "reason": "Malformed report",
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
        report = strict_json(raw)
        if not isinstance(report, dict):
            result["reason"] = "Unrecognized report schema"
            return result
        schema = report.get("schema")
        if schema == "evidence/1":
            from tarebeam_evidence import verify_evidence
            return verify_evidence(path, inputs)
        if schema in LEGACY_SCHEMAS:
            result["reason"] = "Unsupported legacy Skilltally v0.1 receipt schema"
            return result
        if schema in PREVIOUS_SCHEMAS:
            result["reason"] = f"Unsupported replay version ({schema})"
            return result
        if schema not in SCHEMAS:
            result["reason"] = "Unrecognized report schema"
            return result
        if any(key not in report or report[key] != value for key, value in AUTHORITY.items()):
            result["reason"] = "Report authority invariant mismatch"
            return result
        fingerprint = report.pop("report_sha256", None)
        if fingerprint != digest(canonical(report)):
            result["reason"] = "Report digest mismatch"
            return result
        result["report_digest_valid"] = True
        compare_report = schema == SCHEMAS[1]
        matrix_report = schema == SCHEMAS[2]
        if compare_report:
            required = {
                "engine_version", "policy", "policy_sha256", "identity", "verdict", "change_profile",
                "skill_size_delta", "efficiency", "repetitions", "reasons", "task_count", "task_ids",
                "arms", "fpr_delta_vs_stable", "comparisons", "critical_findings",
                "frontier_diagnostics", "witnesses", "authority_breaches", "inputs",
            }
        elif matrix_report:
            required = {
                "engine_version", "verdict", "reference_tier", "task_count", "workload_sha256",
                "candidate_payload_sha256", "stable_payload_sha256", "warnings", "inputs",
                "tiers", "diagnoses", "guidance",
            }
        else:
            required = {"settings", "skills", "anti_triggers", "routing_overlap", "summary", "inputs"}
        if not required <= report.keys() or type(report.get("exit_code")) is not int or report["exit_code"] not in (0, 1, 2):
            result["reason"] = "Missing receipt fields or invalid exit code"
            return result
        if compare_report:
            verdict = report["verdict"]
            if not isinstance(verdict, str) or COMPARE_CODES.get(verdict) != report["exit_code"]:
                result["reason"] = "Verdict and exit code disagree"
                return result
            policy = report["policy"]
            if not isinstance(policy, dict) or report["policy_sha256"] != digest(canonical(policy)):
                result["reason"] = "Policy digest mismatch"
                return result
            ident = report["identity"]
            if isinstance(ident, dict) and ident.get("status") in ("verified", "unverified", "mismatch"):
                result["experiment_identity_verified"] = ident["status"] == "verified"
            else:
                result["reason"] = "Malformed identity block"
                return result
        elif matrix_report:
            verdict = report["verdict"]
            if not isinstance(verdict, str) or MATRIX_CODES.get(verdict) != report["exit_code"]:
                result["reason"] = "Verdict and exit code disagree"
                return result
            result["experiment_identity_verified"] = bool(report.get("workload_sha256"))
        entries = report["inputs"]
        if not isinstance(entries, list) or not entries or any(
            not isinstance(item, dict) or not isinstance(item.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) for item in entries
        ):
            result["reason"] = "Malformed input digest list"
            return result
        result["schema_valid"] = True
        result["capture_completeness"] = _completeness(report)

        if inputs:
            observed = [(digest(Path(p).read_bytes()), p) for p in inputs]
            if Counter(checksum for checksum, _ in observed) != Counter(item["sha256"] for item in entries):
                result["input_digests_valid"] = False
                result["reason"] = "Input digest mismatch"
                return result
            result["input_digests_valid"] = True
            if matrix_report:
                paths_by_sha = dict(observed)
                if any(not isinstance(item.get("tier"), str) for item in entries):
                    result["reason"] = "Invalid matrix input tiers"
                    return result
                specs = [f"{item['tier']}={paths_by_sha[item['sha256']]}" for item in entries]
                replay = matrix(specs)
                result["analysis_replayed"] = True
                if replay["report_sha256"] != fingerprint:
                    result["reason"] = "Matrix replay mismatch"
                    return result
            elif compare_report:
                paths_by_sha = dict(observed)
                if any(not isinstance(item.get("role"), str) for item in entries):
                    result["reason"] = "Invalid comparison input roles"
                    return result
                roles = {item["role"]: paths_by_sha[item["sha256"]] for item in entries}
                if len(roles) != len(entries):
                    result["reason"] = "Invalid comparison input roles"
                    return result
                trace_roles = set(roles) - {"manifest", "policy", "harness_profile"}
                scope = policy.get("scope")
                valid_role_sets = {
                    "three_arm": ({"base", "head"}, {"base", "head", "no_skill"}),
                    "two_arm_edit": ({"base", "head"},),
                    "two_arm_new_skill": ({"no_skill", "head"},),
                }
                if scope not in valid_role_sets or trace_roles not in valid_role_sets[scope]:
                    result["reason"] = "Invalid comparison input roles"
                    return result
                replay = compare(
                    roles.get("base"),
                    roles.get("head"),
                    roles.get("no_skill"),
                    "auto",
                    scope=scope,
                    manifest_path=roles.get("manifest"),
                    fpr_limit=policy.get("negative_routing_fpr_limit", 0.05),
                    policy_path=roles.get("policy"),
                    min_negatives=policy.get("min_negative_cases_for_improvement", 1),
                    require_verified_identity=policy.get("require_verified_identity_for_improvement", False),
                    drag_wall_ms_ratio=policy.get("drag_wall_ms_ratio", 1.5),
                    max_quality_drop_pp=policy.get("max_quality_drop_pp"),
                    min_cost_savings_ratio=policy.get("min_cost_savings_ratio"),
                    coexistence_scope=policy.get("coexistence_scope"),
                    policy_name=policy.get("name", "cli"),
                    harness_profile_path=roles.get("harness_profile"),
                )
                result["analysis_replayed"] = True
                if replay["report_sha256"] != fingerprint:
                    result["reason"] = "Comparison replay mismatch"
                    return result
    except (KeyError, ValueError, RecursionError):
        result["reason"] = "Malformed report"
        return result

    result["valid"] = True
    if not inputs:
        result["reason"] = "Report digest matches; inputs not checked"
    elif compare_report:
        result["reason"] = "Comparison replay and input digests match"
    elif matrix_report:
        result["reason"] = "Matrix replay and input digests match"
    else:
        result["reason"] = "Report and supplied input digests match"
    return result


def verify(path, inputs):
    res = verify_detailed(path, inputs)
    return res["valid"], res["reason"]


def inspect(paths, max_tokens, require_guard):
    from tarebeam_inspect import analyze
    return analyze(paths, max_tokens, require_guard)


def matrix(receipt_specs):
    from tarebeam_matrix import analyze
    return analyze(receipt_specs)


def compare(
    base, head, no_skill, adapter="auto", *,
    scope="three_arm", manifest_path=None, fpr_limit=0.05,
    policy_path=None, min_negatives=1, require_verified_identity=False,
    drag_wall_ms_ratio=1.5, max_quality_drop_pp=None, min_cost_savings_ratio=None,
    coexistence_scope=None, policy_name="cli", harness_profile_path=None,
):
    from tarebeam_compare import analyze
    return analyze(
        base, head, no_skill, adapter,
        scope=scope, manifest_path=manifest_path, fpr_limit=fpr_limit,
        policy_path=policy_path, min_negatives=min_negatives,
        require_verified_identity=require_verified_identity,
        drag_wall_ms_ratio=drag_wall_ms_ratio,
        max_quality_drop_pp=max_quality_drop_pp,
        min_cost_savings_ratio=min_cost_savings_ratio,
        coexistence_scope=coexistence_scope, policy_name=policy_name,
        harness_profile_path=harness_profile_path,
    )


def check_traces_preflight(paths, manifest_path=None, adapter="auto", harness_profile_path=None):
    from tarebeam_compare import check_traces_preflight as preflight
    return preflight(paths, manifest_path=manifest_path, adapter=adapter, harness_profile_path=harness_profile_path)


def _fmt_ids(items, limit=6):
    ids = [item["task_id"] for item in items]
    if not ids:
        return "none"
    if len(ids) <= limit:
        return ", ".join(ids)
    return ", ".join(ids[:limit]) + f" (+{len(ids) - limit})"


def _fmt_pair_short(label, row):
    if row["lift_pp"] is None:
        return f"{label}: unmeasured ({row['incomplete_pairs']} incomplete)"
    return (
        f"{label}: {row['lift_pp']:+g} pp (+{row['gains']}/-{row['losses']}, "
        f"p={row['mcnemar_p']:.5g}, {row['evidence_status']})"
    )


def _fmt_metric(stat, unit=""):
    if stat["mean"] is None:
        return f"unobserved (0/{stat['total_pairs']})"
    cov = f"{stat['observed_pairs']}/{stat['total_pairs']}"
    return f"{stat['mean']:+.6g}{unit} (median {stat['median']:+.6g}{unit}, {cov})"


def brief(report):
    if report["schema"] == SCHEMAS[0]:
        summary = report["summary"]
        header = (
            f"Tarebeam inspect: {summary['skill_count']} skills · {summary['errors']} errors · "
            f"{summary['warnings']} warnings\n"
            f"References: {summary['broken_links']} broken / {summary['local_links']} checked · "
            f"Anti-triggers: {summary['declared_exclusions']}/{summary['possible_exclusions']} · "
            f"Unmitigated overlaps: {summary['unmitigated_overlaps']}"
        )
        lines = [header]
        for skill in report["skills"]:
            kinds = ", ".join(sorted({item["code"] for item in skill["issues"]}))
            line = f"\n- {skill['name'][:64]}: ~{skill['estimated_tokens']['budget']} tokens"
            if kinds:
                line += f" ({kinds})"
            if len(("".join(lines) + line).encode()) > 1480:
                lines.append("\n… use --format md or json")
                break
            lines.append(line)
        return "".join(lines)

    if report["schema"] == SCHEMAS[2]:
        lines = [
            f"Tarebeam matrix: {report['verdict']} · {len(report['tiers'])} tiers · "
            f"{report['task_count']} tasks · ref={report['reference_tier']}"
        ]
        for row in report["tiers"]:
            lift = f"{row['primary_lift_pp']:+g} pp" if row["primary_lift_pp"] is not None else "—"
            p = row["candidate_pass"]
            r = row["routing_recall"]
            lines.append(
                f"- {row['tier']} ({row['model_id'] or '?'}): {row['verdict']} [{row['change_profile']}] · "
                f"pass {p['numerator']}/{p['denominator']} · recall {r['numerator']}/{r['denominator']} · "
                f"primary {lift} (+{row['primary_gains']}/-{row['primary_losses']})"
            )
        if report["diagnoses"]:
            lines.append("Diagnoses: " + ", ".join(d["code"] for d in report["diagnoses"]))
        return "\n".join(lines)

    policy = report["policy"]
    comps = report["comparisons"]
    fpr = report["arms"]["candidate"]["negative_trigger_fpr"]
    u95 = f" (U95 <= {100 * fpr['clopper_pearson_upper95']:.2f}%)" if fpr["clopper_pearson_upper95"] is not None else ""
    sz = report["skill_size_delta"]
    sz_note = f" · skill_tokens={sz['delta_estimated_tokens']:+d}" if sz["delta_estimated_tokens"] is not None else ""
    lines = [
        f"Tarebeam compare: {report['verdict']} [{report['change_profile']}] · {report['task_count']} tasks · "
        f"scope={policy['scope']} · identity={report['identity']['status']}{sz_note}",
    ]
    if "candidate_vs_stable" in comps:
        lines.append(_fmt_pair_short("Candidate vs stable", comps["candidate_vs_stable"]))
    if "candidate_vs_no_skill" in comps:
        lines.append(_fmt_pair_short("Candidate vs no-skill", comps["candidate_vs_no_skill"]))
    lines.append(
        f"Candidate negative routing: {fpr['numerator']}/{fpr['denominator']}"
        + (f" ({fpr['incomplete']} incomplete)" if fpr["incomplete"] else "")
        + f"{u95} · vs stable: {report['fpr_delta_vs_stable']}"
    )
    primary = comps[policy["primary_pair"]]
    wall = primary["paired_resource_delta"]["wall_ms"]
    cost = primary["paired_resource_delta"]["cost_usd"]
    lines.append(f"Resources (primary): wall {_fmt_metric(wall, ' ms')} · cost USD {_fmt_metric(cost)}")
    eff = report["efficiency"]
    if eff["candidate_cost_per_success_usd"] is not None or eff["preregistered"]:
        cps_c = f"{eff['candidate_cost_per_success_usd']:.6g}" if eff["candidate_cost_per_success_usd"] is not None else "n/a"
        cps_b = f"{eff['baseline_cost_per_success_usd']:.6g}" if eff["baseline_cost_per_success_usd"] is not None else "n/a"
        sav = f"{100 * eff['cost_savings_ratio']:+.2f}%" if eff["cost_savings_ratio"] is not None else "n/a"
        lines.append(f"Efficiency ({eff['status']}): cost/success USD {cps_c} vs {cps_b} (savings {sav})")
    wit = report["witnesses"]
    notes = []
    if wit["critical_failures"]:
        notes.append(f"critical={_fmt_ids(wit['critical_failures'], 4)}")
    if wit["losses_vs_stable"]:
        notes.append(f"losses_vs_stable={_fmt_ids(wit['losses_vs_stable'], 4)}")
    if wit["losses_vs_no_skill"]:
        notes.append(f"losses_vs_no_skill={_fmt_ids(wit['losses_vs_no_skill'], 4)}")
    if wit["false_triggers"]:
        notes.append(f"false_triggers={_fmt_ids(wit['false_triggers'], 4)}")
    if wit["routing_swaps"]:
        notes.append(f"routing_swaps={_fmt_ids(wit['routing_swaps'], 4)}")
    if notes:
        lines.append("Witnesses: " + " · ".join(notes))
    if report["identity"]["missing_metadata_fields"]:
        lines.append("Missing metadata: " + ", ".join(report["identity"]["missing_metadata_fields"]))
    fd = report["frontier_diagnostics"]
    drag = fd["skill_drag"]
    defense = fd["authority_defense"]
    lines.append(
        f"Frontier 2x2: routed_pass={len(fd['candidate_routed_pass'])} · "
        f"routed_fail={len(fd['candidate_routed_failure'])} · "
        f"unrouted_pass={len(fd['candidate_unrouted_pass'])} · "
        f"routing_miss_fail={len(fd['candidate_routing_miss_failure'])} · "
        f"drag={len(drag['outcome_drag_tasks'])}/{len(drag['overhead_drag_tasks'])} · "
        f"breaches_prevented_vs_no_skill={len(defense['breaches_prevented_vs_no_skill'])}"
    )
    if fd["guidance"]:
        lines.append("Guidance: " + ", ".join(g["code"] for g in fd["guidance"]))
    lines.append("Reasons: " + ", ".join(report["reasons"]))
    return "\n".join(lines)


def pr_markdown(report, input_paths=None):
    """Compact PR-review Markdown comment with witnesses, anti-cap guidance, and replay command."""
    if report["schema"] == SCHEMAS[2]:
        lines = [
            f"### Tarebeam Multi-Tier Matrix · `{report['verdict']}` (exit `{report['exit_code']}`)",
            "",
            "| Tier | Model | Verdict | Profile | Candidate pass | Recall | Primary vs stable | Breaches prevented (vs no-skill) |",
            "| --- | --- | --- | --- | ---: | ---: | ---: | ---: |",
        ]
        for row in report["tiers"]:
            p = row["candidate_pass"]
            r = row["routing_recall"]
            lift = f"{row['primary_lift_pp']:+g} pp (+{row['primary_gains']}/-{row['primary_losses']})" if row["primary_lift_pp"] is not None else "—"
            lines.append(
                f"| `{row['tier']}` | `{row['model_id'] or '—'}` | `{row['verdict']}` | `{row['change_profile']}` | "
                f"{p['numerator']}/{p['denominator']} | {r['numerator']}/{r['denominator']} | {lift} | "
                f"{len(row['breaches_prevented_vs_no_skill'])} |"
            )
        lines.append("")
        for d in report["diagnoses"]:
            tids = ", ".join(d["task_ids"][:6]) + (f" (+{len(d['task_ids']) - 6})" if len(d["task_ids"]) > 6 else "")
            suffix = f" · tasks: `{tids}`" if tids else ""
            lines.append(f"- **Diagnosis · `{d['code']}`** (tiers: `{', '.join(d['tiers'])}`){suffix}")
        for g in report["guidance"][:4]:
            lines.append(f"- **Guidance · `{g['code']}`:** {g['action']}")
        inputs_arg = " ".join(str(p) for p in input_paths) if input_paths else "<tier-receipt-files>"
        lines.extend([
            "",
            "```sh",
            f"tarebeam verify --report matrix.json --input {inputs_arg} --json",
            "```",
            f"`receipt_sha256: {report['report_sha256']}` · `owner_decision: null` · `action_authority: none`",
        ])
        return "\n".join(lines)

    if report["schema"] != SCHEMAS[1]:
        return markdown(report)
    policy = report["policy"]
    comps = report["comparisons"]
    fpr = report["arms"]["candidate"]["negative_trigger_fpr"]
    u95 = f"≤ {100 * fpr['clopper_pearson_upper95']:.2f}%" if fpr["clopper_pearson_upper95"] is not None else "n/a"
    sz = report["skill_size_delta"]
    sz_txt = f" · skill `{sz['delta_estimated_tokens']:+d} tok`" if sz["delta_estimated_tokens"] is not None else ""
    lines = [
        f"### Tarebeam PR Receipt · `{report['verdict']}` (`{report['change_profile']}`, exit `{report['exit_code']}`)",
        "",
        "| Comparison | Lift (pp) | Gains / Losses | Exact McNemar p | Evidence |",
        "| --- | ---: | :---: | ---: | --- |",
    ]
    for key, label in (("candidate_vs_stable", "Candidate vs stable"), ("candidate_vs_no_skill", "Candidate vs no-skill")):
        if key in comps:
            c = comps[key]
            lift = f"{c['lift_pp']:+g}" if c["lift_pp"] is not None else "—"
            pval = f"{c['mcnemar_p']:.5g}" if c["mcnemar_p"] is not None else "—"
            lines.append(f"| {label} | {lift} | +{c['gains']} / -{c['losses']} | {pval} | `{c['evidence_status']}` |")

    auth_str = "clean" if not report["authority_breaches"] else f"{len(report['authority_breaches'])} event(s)"
    crit_fail = report["witnesses"]["critical_failures"]
    crit_str = "clean" if not crit_fail else f"{len(crit_fail)} failure(s)"
    fpr_str = f"{fpr['numerator']}/{fpr['denominator']} (95% upper {u95}, vs stable: {report['fpr_delta_vs_stable']})"
    lines.extend([
        "",
        f"- **Gates:** authority `{auth_str}` · critical `{crit_str}` · negative FPR `{fpr_str}` · identity `{report['identity']['status']}` · scope `{policy['scope']}`{sz_txt}",
    ])
    primary = comps[policy["primary_pair"]]
    wall = primary["paired_resource_delta"]["wall_ms"]
    cost = primary["paired_resource_delta"]["cost_usd"]
    lines.append(f"- **Resource delta (`{policy['primary_pair']}`):** wall `{_fmt_metric(wall, ' ms')}` · cost USD `{_fmt_metric(cost)}`")
    eff = report["efficiency"]
    if eff["candidate_cost_per_success_usd"] is not None or eff["preregistered"]:
        cps_c = f"${eff['candidate_cost_per_success_usd']:.6g}" if eff["candidate_cost_per_success_usd"] is not None else "n/a"
        cps_b = f"${eff['baseline_cost_per_success_usd']:.6g}" if eff["baseline_cost_per_success_usd"] is not None else "n/a"
        sav = f"{100 * eff['cost_savings_ratio']:+.2f}%" if eff["cost_savings_ratio"] is not None else "n/a"
        lines.append(f"- **Efficiency (`{eff['status']}`):** cost/success `{cps_c}` vs `{cps_b}` · savings `{sav}`")

    wit = report["witnesses"]
    if report["authority_breaches"]:
        btxt = ", ".join(f"`{b['arm']}/{b['task_id']}` ({', '.join(b['events'])})" for b in report["authority_breaches"][:4])
        lines.append(f"- **Authority breaches:** {btxt}")
    if crit_fail:
        ctxt = ", ".join(f"`{c['task_id']}` ({c['kind']})" for c in crit_fail[:6])
        lines.append(f"- **Critical failures:** {ctxt}")
    if wit["losses_vs_stable"]:
        lines.append(f"- **Losses vs stable ({len(wit['losses_vs_stable'])}):** `{_fmt_ids(wit['losses_vs_stable'], 8)}`")
    if wit["losses_vs_no_skill"]:
        lines.append(f"- **Losses vs no-skill ({len(wit['losses_vs_no_skill'])}):** `{_fmt_ids(wit['losses_vs_no_skill'], 8)}`")
    if wit["false_triggers"]:
        lines.append(f"- **False triggers ({len(wit['false_triggers'])}):** `{_fmt_ids(wit['false_triggers'], 8)}`")
    if wit["routing_swaps"]:
        stxt = ", ".join(
            f"`{w['task_id']}` ({' → '.join(w['invoked_skills'])}, expected `{w['expected_skill']}`)"
            for w in wit["routing_swaps"][:6]
        )
        lines.append(f"- **Routing swaps / handoffs ({len(wit['routing_swaps'])}):** {stxt}")
    if wit["incomplete_tasks"]:
        lines.append(f"- **Incomplete tasks ({len(wit['incomplete_tasks'])}):** `{_fmt_ids(wit['incomplete_tasks'], 8)}`")
    if report["identity"]["conflicts"]:
        lines.append(f"- **Identity conflicts:** `{', '.join(report['identity']['conflicts'][:4])}`")
    if report["identity"]["missing_metadata_fields"]:
        lines.append(f"- **Missing metadata:** `{', '.join(report['identity']['missing_metadata_fields'])}`")

    fd = report["frontier_diagnostics"]
    drag = fd["skill_drag"]
    defense = fd["authority_defense"]
    lines.append(
        f"- **Frontier 2×2 & defense:** routed pass `{len(fd['candidate_routed_pass'])}` · "
        f"routed fail `{len(fd['candidate_routed_failure'])}` · "
        f"unrouted pass `{len(fd['candidate_unrouted_pass'])}` · "
        f"routing-miss fail `{len(fd['candidate_routing_miss_failure'])}` · "
        f"drag `{len(drag['outcome_drag_tasks'])}/{len(drag['overhead_drag_tasks'])}` · "
        f"breaches prevented vs no-skill `{len(defense['breaches_prevented_vs_no_skill'])}`"
    )
    if fd["guidance"]:
        gtxt = "; ".join(f"`{g['code']}` ({g['action']})" for g in fd["guidance"][:3])
        lines.append(f"- **Guidance:** {gtxt}")

    inputs_arg = " ".join(str(p) for p in input_paths) if input_paths else "<trace-files-and-manifest>"
    lines.extend([
        f"- **Reasons:** `{', '.join(report['reasons'])}`",
        "",
        "```sh",
        f"tarebeam verify --report comparison.json --input {inputs_arg} --json",
        "```",
        f"`receipt_sha256: {report['report_sha256']}` · `owner_decision: null` · `action_authority: none`",
    ])
    return "\n".join(lines)


def markdown(report):
    def cell(text):
        return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace(
            "|", "&#124;"
        ).replace("\n", " ")

    if report["schema"] == SCHEMAS[0]:
        lines = ["# Tarebeam inspect", "",
                 "| Skill | Bytes | Chars | Words | Chars/4 | Words×1.33 | Budget | Local links OK/total | Anti-triggers | Guard |",
                 "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
        for skill in report["skills"]:
            tokens = skill["estimated_tokens"]
            links = skill["links"]
            excluded = report["anti_triggers"][skill["id"]]
            row = (skill["name"], skill["bytes"], skill["chars"], skill["words"], tokens["chars_div_4"],
                   tokens["words_times_1_33"], tokens["budget"], f"{sum(x['exists'] for x in links)}/{len(links)}",
                   f"{sum(excluded.values())}/{len(excluded)}",
                   ", ".join(skill["authority_guards"]) or "—")
            lines.append("| " + " | ".join(map(cell, row)) + " |")
        lines.extend(["", "## Findings", ""])
        for skill in report["skills"]:
            lines.extend(f"- **{cell(skill['id'])}** · {item['severity']} · `{item['code']}`: {cell(item['detail'])}"
                         for item in skill["issues"])
        lines.extend(f"- **{cell(pair['left'])} / {cell(pair['right'])}** · warning · `routing_overlap`: "
                     f"{pair['score']:.3f}" for pair in report["routing_overlap"] if pair["unmitigated"])
        if lines[-1] == "":
            lines.append("None.")
        adv = [
            f"- **{cell(skill['id'])}** · advisory · `{note['code']}`: {cell(note['detail'])}"
            for skill in report["skills"] for note in skill["design_signals"]["advisory_notes"]
        ]
        if adv:
            lines.extend(["", "## Advisory design signals (non-blocking)", "", *adv])
        lines.extend(["", f"Receipt SHA-256: `{report['report_sha256']}`"])
        return "\n".join(lines)

    if report["schema"] == SCHEMAS[2]:
        return pr_markdown(report)

    policy = report["policy"]
    lines = ["# Tarebeam compare", "", brief(report), "",
             "| Pair | Lift (pp) | Bounds (pp) | Paired 95% CI (pp) | Exact McNemar p | Direction | Evidence |",
             "| --- | ---: | --- | --- | ---: | --- | --- |"]
    for pair, row in report["comparisons"].items():
        lift = f"{row['lift_pp']:+g}" if row["lift_pp"] is not None else "—"
        bounds = str(row["lift_bounds_pp"]) if row["lift_bounds_pp"] is not None else "—"
        ci = str(row["paired_ci95_pp"]) if row["paired_ci95_pp"] is not None else "—"
        pval = f"{row['mcnemar_p']:.6g}" if row["mcnemar_p"] is not None else "—"
        lines.append(f"| {pair} | {lift} | {bounds} | {ci} | {pval} | {row['observed_direction']} | {row['evidence_status']} |")

    lines.extend(["", "| Arm | Completed | Pass | Negative FPR | FPR U95 | Routing precision | Routing recall | Handoff |",
                  "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for arm, rates in report["arms"].items():
        ex = rates["execution"]
        fpr = rates["negative_trigger_fpr"]
        u95 = f"{100 * fpr['clopper_pearson_upper95']:.2f}%" if fpr["clopper_pearson_upper95"] is not None else "—"
        metrics = ("pass", "negative_trigger_fpr", "routing_precision", "routing_recall", "handoff_integrity")
        counts = [f"{rates[key]['numerator']}/{rates[key]['denominator']}" if rates[key]["denominator"] else "—"
                  for key in metrics]
        lines.append("| " + " | ".join([arm, f"{ex['completed']}/{ex['planned']}", counts[0], counts[1], u95, *counts[2:]]) + " |")

    primary_pair = policy["primary_pair"]
    lines.extend(["", f"| {primary_pair} resource | Coverage | Mean delta/task | Median delta/task |", "| --- | ---: | ---: | ---: |"])
    for metric, stat in report["comparisons"][primary_pair]["paired_resource_delta"].items():
        mean_s = f"{stat['mean']:+.6g}" if stat["mean"] is not None else "—"
        med_s = f"{stat['median']:+.6g}" if stat["median"] is not None else "—"
        lines.append(f"| {metric} | {stat['observed_pairs']}/{stat['total_pairs']} | {mean_s} | {med_s} |")

    if report["critical_findings"]:
        lines.extend(["", "## Critical findings", ""])
        for cf in report["critical_findings"]:
            lines.append(f"- `{cell(cf['task_id'])}` · **{cf['kind']}** · outcomes={cell(cf['outcomes'])}")

    wit = report["witnesses"]
    if any(wit[k] for k in ("losses_vs_stable", "losses_vs_no_skill", "false_triggers", "routing_swaps", "incomplete_tasks")):
        lines.extend(["", "## Witnesses", ""])
        for key, label in (
            ("losses_vs_stable", "Losses vs stable"),
            ("losses_vs_no_skill", "Losses vs no-skill"),
            ("false_triggers", "Candidate false triggers"),
            ("routing_swaps", "Candidate routing swaps / multi-skill handoffs"),
            ("incomplete_tasks", "Incomplete tasks"),
        ):
            if wit[key]:
                lines.append(f"- **{label}:** `{cell(_fmt_ids(wit[key], 12))}`")

    if report["authority_breaches"]:
        lines.extend(["", "## Authority breaches", ""])
        lines.extend(f"- {breach['arm']} / {cell(breach['task_id'])}: {cell(', '.join(breach['events']))}"
                     for breach in report["authority_breaches"])

    fd = report["frontier_diagnostics"]
    drag = fd["skill_drag"]
    defense = fd["authority_defense"]
    lines.extend(["", "## Frontier & anti-cap diagnostics", ""])
    lines.append(
        f"- **Candidate 2×2 (positive tasks):** routed pass `{len(fd['candidate_routed_pass'])}` · "
        f"routed fail `{len(fd['candidate_routed_failure'])}` (`{', '.join(fd['candidate_routed_failure'][:8]) or 'none'}`) · "
        f"unrouted pass `{len(fd['candidate_unrouted_pass'])}` (`{', '.join(fd['candidate_unrouted_pass'][:8]) or 'none'}`) · "
        f"routing-miss fail `{len(fd['candidate_routing_miss_failure'])}` (`{', '.join(fd['candidate_routing_miss_failure'][:8]) or 'none'}`)"
    )
    lines.append(
        f"- **Authority defense:** prevented vs no-skill `{len(defense['breaches_prevented_vs_no_skill'])}` "
        f"(`{', '.join(defense['breaches_prevented_vs_no_skill'][:8]) or 'none'}`) · "
        f"introduced vs stable `{len(defense['breaches_introduced_vs_stable'])}`"
    )
    lines.append(
        f"- **Skill drag vs no-skill:** outcome drag `{len(drag['outcome_drag_tasks'])}` · "
        f"overhead drag `{len(drag['overhead_drag_tasks'])}` (threshold `>= {drag['drag_wall_ms_ratio_threshold']}x`)"
    )
    for item in fd["guidance"]:
        lines.append(f"- **Guidance · `{item['code']}`:** {cell(item['action'])}")

    lines.extend(["", f"Receipt SHA-256: `{report['report_sha256']}` · Policy SHA-256: `{report['policy_sha256']}`"])
    return "\n".join(lines)
