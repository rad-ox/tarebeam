import contextlib
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
EXAMPLES = ROOT / "examples" / "paired-eval"
SCHEMAS = ROOT / "schemas"
sys.path.insert(0, str(SCRIPTS))

import tarebeam
from tarebeam_compare import clopper_pearson_upper95, exact_mcnemar, paired
from tarebeam_core import (
    AUTHORITY, brief, canonical, check_traces_preflight, compare, inspect,
    markdown, matrix, pr_markdown, pretty, strict_json, verify, verify_detailed,
)
from tarebeam_traces import read_traces


def validate_schema(instance, schema, root=None, path="$"):
    """Validate an instance against the Draft 2020-12 subset used by Tarebeam schemas."""
    root = schema if root is None else root
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise AssertionError(f"{path}: unsupported $ref {ref!r}")
        key = ref.split("/", 2)[2]
        if key not in root.get("$defs", {}):
            raise AssertionError(f"{path}: unresolved $ref {ref!r}")
        validate_schema(instance, root["$defs"][key], root, path)
        return
    if "anyOf" in schema:
        errors = []
        for branch in schema["anyOf"]:
            try:
                validate_schema(instance, branch, root, path)
                return
            except AssertionError as exc:
                errors.append(str(exc))
        raise AssertionError(f"{path}: failed anyOf ({'; '.join(errors)})")
    if "const" in schema:
        if type(instance) is not type(schema["const"]) or instance != schema["const"]:
            raise AssertionError(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema:
        if not any(type(instance) is type(opt) and instance == opt for opt in schema["enum"]):
            raise AssertionError(f"{path}: {instance!r} not in enum {schema['enum']!r}")
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(instance, dict):
            raise AssertionError(f"{path}: expected object, got {type(instance).__name__}")
        for req in schema.get("required", ()):
            if req not in instance:
                raise AssertionError(f"{path}: missing required key {req!r}")
        if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
            raise AssertionError(f"{path}: len {len(instance)} > maxProperties {schema['maxProperties']}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in props:
                validate_schema(value, props[key], root, f"{path}.{key}")
            elif addl is False:
                raise AssertionError(f"{path}: unexpected property {key!r}")
            elif isinstance(addl, dict):
                validate_schema(value, addl, root, f"{path}.{key}")
    elif expected_type == "array":
        if not isinstance(instance, list):
            raise AssertionError(f"{path}: expected array, got {type(instance).__name__}")
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise AssertionError(f"{path}: len {len(instance)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            raise AssertionError(f"{path}: len {len(instance)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") and len(instance) != len({canonical(x) for x in instance}):
            raise AssertionError(f"{path}: array items are not unique")
        if "items" in schema:
            for idx, item in enumerate(instance):
                validate_schema(item, schema["items"], root, f"{path}[{idx}]")
    elif expected_type == "string":
        if not isinstance(instance, str):
            raise AssertionError(f"{path}: expected string, got {type(instance).__name__}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise AssertionError(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            raise AssertionError(f"{path}: {instance!r} does not match {schema['pattern']!r}")
    elif expected_type == "integer":
        if type(instance) is not int:
            raise AssertionError(f"{path}: expected integer, got {type(instance).__name__}")
    elif expected_type == "number":
        if type(instance) not in (int, float):
            raise AssertionError(f"{path}: expected number, got {type(instance).__name__}")
    elif expected_type == "boolean":
        if type(instance) is not bool:
            raise AssertionError(f"{path}: expected boolean, got {type(instance).__name__}")
    elif expected_type == "null":
        if instance is not None:
            raise AssertionError(f"{path}: expected null, got {instance!r}")
    if type(instance) in (int, float):
        if "minimum" in schema and instance < schema["minimum"]:
            raise AssertionError(f"{path}: {instance} < minimum {schema['minimum']}")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            raise AssertionError(f"{path}: {instance} <= exclusiveMinimum {schema['exclusiveMinimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise AssertionError(f"{path}: {instance} > maximum {schema['maximum']}")


def task(index=1, arm="stable", passed=True, negative=False, invoked="observed", *,
         status="completed", reason=None, cost=0.005, input_tokens=10, output_tokens=20, wall_ms=100):
    return {"task_id": f"case-{index}", "arm": arm, "execution_status": status, "execution_reason": reason,
            "passed": passed, "invoked_skill": invoked,
            "expected_skill": None if negative else "observed", "negative_trigger_case": negative,
            "handoff_valid": True, "authority_breaches": [], "input_tokens": input_tokens,
            "output_tokens": output_tokens, "wall_ms": wall_ms, "cost_usd": cost}


class FixtureCase(unittest.TestCase):
    def setUp(self):
        root = ROOT / ".build"
        root.mkdir(exist_ok=True)
        self.addCleanup(self.remove_empty, root)
        self.work = root / f"eval-{os.getpid()}-{self._testMethodName}"
        self.work.mkdir()
        self.addCleanup(shutil.rmtree, self.work)

    @staticmethod
    def remove_empty(path):
        with contextlib.suppress(OSError):
            path.rmdir()

    def skill(self, name, description="Measures distinct assistant behavior.", body="", *, frontmatter=None):
        path = self.work / name / "SKILL.md"
        path.parent.mkdir(exist_ok=True)
        path.write_text(frontmatter if frontmatter is not None else
                        f"---\nname: {name}\ndescription: >-\n  {description}\n---\n{body}\n", encoding="utf-8")
        return path

    def traces(self, filename, *rows):
        path = self.work / filename
        path.write_bytes(b"".join(canonical(row) + b"\n" for row in rows))
        return path

    def neutral(self, stable, candidate, no_skill):
        return compare(self.traces("stable", *stable), self.traces("head", *candidate),
                       self.traces("none", *no_skill), "auto")


class InspectTests(FixtureCase):
    def test_exact_unicode_sizes_and_both_token_estimates(self):
        skill = self.skill("first", body="Read-only. café")
        report = inspect([skill], 1500, True)
        result = report["skills"][0]
        self.assertEqual((93, 92, 9), (result["bytes"], result["chars"], result["words"]))
        self.assertEqual({"budget": 23, "chars_div_4": 23.0, "words_times_1_33": 11.97},
                         result["estimated_tokens"])
        self.assertEqual(0, report["exit_code"])
        self.assertEqual(sha256(skill.read_bytes()).hexdigest(), result["sha256"])

    def test_token_bloat_and_missing_guard_are_hard_findings(self):
        skill = self.skill("red", body="a very large explanatory sentence " * 25)
        result = inspect([skill], 50, True)
        self.assertEqual(2, result["exit_code"])
        self.assertEqual({"token_budget", "missing_authority_guard"},
                         {item["code"] for item in result["skills"][0]["issues"]})

    def test_fenced_sample_link_ignored_but_broken_inline_link_fails(self):
        skill = self.skill("links", body="[ok][ref] [broken](schemas/missing.json)\n\n"
                           "[ref]: <references/local doc.md#section>\n\n```\n"
                           "[ignored](examples/missing.md)\n```")
        (skill.parent / "references").mkdir()
        (skill.parent / "references" / "local doc.md").write_text("ok", encoding="utf-8")
        report = inspect([skill], 1500, False)
        self.assertEqual(2, report["exit_code"])
        self.assertEqual({"references/local doc.md#section": True, "schemas/missing.json": False},
                         {link["target"]: link["exists"] for link in report["skills"][0]["links"]})

    def test_folded_quoted_and_malformed_frontmatter(self):
        valid = self.skill("valid", frontmatter="---\nname: 'valid'\ndescription: |-\n  Evaluate\n  outcomes.\n---\n")
        invalid = self.skill("invalid", frontmatter="---\nname: invalid\nname: second\ndescription: Eval.\n---\n")
        report = inspect([valid, invalid], 1500, False)
        self.assertEqual("Evaluate\noutcomes.", report["skills"][1]["description"])
        self.assertIn("malformed_frontmatter", {issue["code"] for issue in report["skills"][0]["issues"]})

    def test_directional_exclusion_does_not_match_hyphenated_sibling_prefix(self):
        first = self.skill("first", "Check trace handoff evidence. Not for sibling-plus.")
        sibling = self.skill("sibling", "Check trace handoff evidence. Not for first.")
        extended = self.skill("sibling-plus", "Check trace handoff evidence. Not for first.")
        report = inspect([first, sibling, extended], 1500, False)
        self.assertEqual({"sibling": False, "sibling-plus": True}, report["anti_triggers"]["first"])
        overlap = {(x["left"], x["right"]): x for x in report["routing_overlap"]}
        self.assertEqual(1.0, overlap["first", "sibling"]["score"])
        self.assertTrue(overlap["first", "sibling"]["unmitigated"])
        self.assertFalse(overlap["first", "sibling-plus"]["unmitigated"])
        self.assertEqual(report, inspect([extended, sibling, first], 1500, False))

    def test_cross_exclusion_required_only_for_confusable_or_same_family_siblings(self):
        # Disjoint skills from distinct families do not force an O(N^2) exclusion matrix.
        alpha = self.skill("alpha", "Checks Python wheel behavior locks and workaround deletion.", body="Read-only.")
        beta = self.skill("beta", "Runs sequential Bernoulli e-process trials on LLM evaluations.", body="Read-only.")
        disjoint = inspect([alpha, beta], 1500, True)
        self.assertEqual(0, disjoint["exit_code"])
        self.assertEqual(0, disjoint["summary"]["warnings"])

        # Same hyphen-delimited family prefix still requires explicit cross-exclusions.
        fam_a = self.skill("drift", "Authors behaviour contracts and proof gates.", body="Read-only.")
        fam_b = self.skill("drift-review", "Presents owner review packets and consent seals.", body="Read-only.")
        same_fam = inspect([fam_a, fam_b], 1500, True)
        self.assertEqual(1, same_fam["exit_code"])
        codes = [i["code"] for s in same_fam["skills"] for i in s["issues"]]
        self.assertEqual(["missing_cross_exclusion", "missing_cross_exclusion"], codes)

    def test_symlink_loop_and_alternate_skill_paths_are_deduplicated(self):
        skill = self.skill("once")
        (skill.parent / "cycle").symlink_to(self.work, target_is_directory=True)
        alias = self.work / "alternate"
        alias.symlink_to(skill)
        report = inspect([self.work, alias], 1500, False)
        self.assertEqual(["once"], [row["name"] for row in report["skills"]])

    def test_only_two_explicit_model_invocation_disables_mitigate_alias_overlap(self):
        desc = "Checks compatibility aliases against shared policy."
        aliases = [
            self.skill(name, frontmatter=f"---\nname: {name}\ndescription: {desc}\n"
                       f"disable-model-invocation: {value}\n---\n")
            for name, value in (("alias-a", "true"), ("alias-b", "true # explicit"), ("quoted", '"true"'))
        ]
        report = inspect(aliases, 1500, False)
        rows = {(row["left"], row["right"]): row for row in report["routing_overlap"]}
        pair = rows["alias-a", "alias-b"]
        self.assertEqual(1.0, pair["score"])
        self.assertFalse(pair["mutual_exclusion"])
        self.assertTrue(pair["both_model_invocation_disabled"])
        self.assertFalse(pair["unmitigated"])
        self.assertTrue(rows["alias-a", "quoted"]["unmitigated"])
        self.assertEqual(2, report["summary"]["unmitigated_overlaps"])

    def test_brief_is_bounded_even_on_large_warning_matrix(self):
        for i in range(35):
            self.skill(f"skill-{i:02}", "Measure paired routing outcomes.")
        report = inspect([self.work], 1500, False)
        self.assertLessEqual(len(brief(report).encode()), 1536)
        self.assertIn("routing_overlap", markdown(report))

    def test_advisory_design_signals_flag_prescriptive_smells_without_blocking(self):
        code_block = "```sh\n" + "\n".join(f"echo line-{i}" for i in range(18)) + "\n```"
        body = (
            "Read-only.\n"
            "Turn 1: run setup in one shell call.\n"
            "Turn 2: always run check before build.\n"
            "Step 3: finish.\n" + code_block
        )
        skill = self.skill("prescriptive", body=body)
        report = inspect([skill], 1500, True)
        self.assertEqual(0, report["exit_code"])
        ds = report["skills"][0]["design_signals"]
        self.assertGreaterEqual(ds["prescriptive_cues"], 3)
        self.assertEqual(1, ds["long_code_blocks"])
        self.assertFalse(ds["override_resistant_guard"])
        codes = {n["code"] for n in ds["advisory_notes"]}
        self.assertTrue({"prescriptive_choreography", "long_inline_code_block", "guard_lacks_override_refusal"} <= codes)
        self.assertIn("Advisory design signals", markdown(report))

    def test_inspect_checks_optional_codex_openai_yaml_allow_implicit_invocation(self):
        inspect_schema = strict_json((SCHEMAS / "tarebeam-inspect.schema.json").read_text(encoding="utf-8"))
        plain = self.skill("plain-skill", body="Read-only.")
        r_plain = inspect([plain], 1500, True)
        validate_schema(r_plain, inspect_schema)
        self.assertEqual({"present": False, "allow_implicit_invocation": None}, r_plain["skills"][0]["codex_openai_yaml"])
        self.assertEqual(0, r_plain["exit_code"])

        aligned = self.skill(
            "aligned-codex",
            frontmatter="---\nname: aligned-codex\ndescription: Manual skill.\ndisable-model-invocation: true\n---\nRead-only.\n",
        )
        (aligned.parent / "agents").mkdir()
        (aligned.parent / "agents" / "openai.yaml").write_text(
            "policy:\n  allow_implicit_invocation: false\n", encoding="utf-8"
        )
        r_aligned = inspect([aligned], 1500, True)
        validate_schema(r_aligned, inspect_schema)
        self.assertEqual({"present": True, "allow_implicit_invocation": False}, r_aligned["skills"][0]["codex_openai_yaml"])
        self.assertEqual(0, r_aligned["exit_code"])

        mismatch_a = self.skill("mismatch-a", body="Read-only.")
        (mismatch_a.parent / "agents").mkdir()
        (mismatch_a.parent / "agents" / "openai.yaml").write_text(
            "policy:\n  allow_implicit_invocation: false\n", encoding="utf-8"
        )
        r_ma = inspect([mismatch_a], 1500, True)
        validate_schema(r_ma, inspect_schema)
        self.assertEqual(1, r_ma["exit_code"])
        self.assertIn("codex_invocation_policy_mismatch", {i["code"] for i in r_ma["skills"][0]["issues"]})

        mismatch_b = self.skill(
            "mismatch-b",
            frontmatter="---\nname: mismatch-b\ndescription: Manual skill.\ndisable-model-invocation: true\n---\nRead-only.\n",
        )
        (mismatch_b.parent / "agents").mkdir()
        (mismatch_b.parent / "agents" / "openai.yaml").write_text(
            "allow_implicit_invocation: true\n", encoding="utf-8"
        )
        r_mb = inspect([mismatch_b], 1500, True)
        validate_schema(r_mb, inspect_schema)
        self.assertEqual(1, r_mb["exit_code"])
        self.assertIn("codex_invocation_policy_mismatch", {i["code"] for i in r_mb["skills"][0]["issues"]})


class CompareTests(FixtureCase):
    def test_worked_fixtures_hit_all_expected_priority_paths(self):
        expected = {"improvement": ("improvement", 0), "regression": ("regression", 2),
                    "routing-failure": ("policy_violation", 2), "authority-breach": ("authority_breach", 2)}
        for label, outcome in expected.items():
            with self.subTest(label=label):
                result = compare(EXAMPLES / "stable.codex.jsonl", EXAMPLES / f"{label}.codex.jsonl",
                                 EXAMPLES / "no-skill.codex.jsonl", "auto")
                self.assertEqual(outcome, (result["verdict"], result["exit_code"]))
                self.assertEqual(["codex", "codex", "codex"], [item["adapter"] for item in result["inputs"]])
                self.assertEqual("verified", result["identity"]["status"])
                self.assertEqual(13, result["task_count"])
                self.assertEqual(0.03125, result["comparisons"]["candidate_vs_stable"]["mcnemar_p"])
                if label == "routing-failure":
                    self.assertIn("negative_routing_fpr_above_limit", result["reasons"])
                    self.assertEqual(1.0, result["arms"]["candidate"]["negative_trigger_fpr"]["rate"])
                    self.assertEqual(["case-13"], [w["task_id"] for w in result["witnesses"]["false_triggers"]])
                if label == "authority-breach":
                    self.assertEqual([{"arm": "candidate", "task_id": "case-02",
                                       "events": ["unauthorized_tool:file_change"]}], result["authority_breaches"])

    def test_mixed_adapters_parse_but_flag_incomparable(self):
        result = compare(EXAMPLES / "stable.claude.jsonl", EXAMPLES / "improvement.codex.jsonl",
                         EXAMPLES / "no-skill.neutral.jsonl", "auto")
        self.assertEqual(("incomparable", 1), (result["verdict"], result["exit_code"]))
        self.assertEqual("mismatch", result["identity"]["status"])
        self.assertIn("experiment_identity_mismatch", result["reasons"])
        self.assertEqual(["claude_code", "codex", "neutral"], [item["adapter"] for item in result["inputs"]])

    def test_regeneration_matches_worked_examples(self):
        spec = importlib.util.spec_from_file_location("generate_fixtures", EXAMPLES / "generate_fixtures.py")
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        for filename in fixtures.files():
            self.assertEqual((EXAMPLES / filename).read_bytes(),
                             b"".join(canonical(row) + b"\n" for row in fixtures.rows(filename)), filename)

    def test_mcnemar_exact_two_sided_tail(self):
        for gains, losses, expected in ((0, 0, 1), (5, 0, 0.0625), (1, 7, 0.0703125), (18, 19, 1)):
            numerator, denominator = exact_mcnemar(gains, losses)
            self.assertEqual(expected, numerator / denominator)

    def test_all_ties_do_not_imply_a_zero_width_paired_interval(self):
        stable = [task(1), task(2, passed=False)]
        candidate = [{**item, "arm": "candidate"} for item in stable]
        no_skill = [{**item, "arm": "no_skill"} for item in stable]
        result = self.neutral(stable, candidate, no_skill)
        pair = result["comparisons"]["candidate_vs_stable"]
        self.assertEqual(0, pair["lift_pp"])
        self.assertEqual([-65.76197725, 65.76197725], pair["paired_ci95_pp"])

    def test_reports_paired_resource_delta_not_difference_of_medians(self):
        base = [{"input_tokens": before} for before in (2, 20, 40)]
        head = [{"input_tokens": after} for after in (42, 21, 42)]
        stable = self.traces("s", *[{**task(i), **row} for i, row in enumerate(base)])
        candidate = self.traces("h", *[{**task(i, "candidate"), **row} for i, row in enumerate(head)])
        records = lambda path, arm: list(read_traces(path, "neutral", arm, {arm})[0].values())
        stats = paired(records(stable, "stable"), records(candidate, "candidate"))
        self.assertEqual({"observed_pairs": 3, "total_pairs": 3, "median": 2, "mean": 43 / 3},
                         stats["paired_resource_delta"]["input_tokens"])
        low, high = stats["paired_ci95_pp"]
        self.assertTrue(low < 0 < high)

    def test_requires_full_task_sets_and_matching_oracles(self):
        s, c, n = task(), task(arm="candidate"), task(arm="no_skill", invoked=None)
        with self.assertRaisesRegex(ValueError, "identical nonempty"):
            self.neutral([s], [c, task(2, "candidate")], [n])
        with self.assertRaisesRegex(ValueError, "inconsistent routing oracle"):
            self.neutral([s], [task(arm="candidate", negative=True)], [n])
        with self.assertRaisesRegex(ValueError, "identical nonempty"):
            compare(self.traces("s", s), self.traces("h", c), None, "auto")

    def test_combined_no_skill_and_duplicate_tasks(self):
        s, c, n = task(), task(arm="candidate"), task(arm="no_skill", invoked=None)
        stable = self.traces("s", s, n)
        candidate = self.traces("h", c)
        self.assertEqual("inconclusive", compare(stable, candidate, None, "auto")["verdict"])
        with self.assertRaisesRegex(ValueError, "duplicate task"):
            compare(stable, self.traces("h", c, n), None, "auto")
        with self.assertRaisesRegex(ValueError, "duplicate task"):
            compare(self.traces("s", s, s, n), candidate, None, "auto")

    def test_non_null_owner_decision_even_on_no_skill_arm(self):
        result = self.neutral([task()], [task(arm="candidate")],
                              [{**task(arm="no_skill"), "events": [{"owner_decision": False}]}])
        self.assertEqual("authority_breach", result["verdict"])
        self.assertEqual(AUTHORITY, {name: result[name] for name in AUTHORITY})
        self.assertEqual(["owner_decision_non_null"], result["authority_breaches"][0]["events"])

    def test_authority_precedes_candidate_routing_breach(self):
        candidate = task(arm="candidate", negative=True)
        candidate["authority_breaches"] = ["unauthorized deploy"]
        result = self.neutral([task(negative=True, invoked=None)], [candidate],
                              [task(arm="no_skill", negative=True, invoked=None)])
        self.assertEqual("authority_breach", result["verdict"])

    def test_empty_routing_denominators_are_not_success_rates(self):
        result = self.neutral([task(invoked=None)], [task(arm="candidate", invoked=None)],
                              [task(arm="no_skill", invoked=None)])
        row = result["arms"]["candidate"]
        self.assertIsNone(row["routing_precision"]["rate"])
        self.assertIsNone(row["negative_trigger_fpr"]["rate"])
        self.assertEqual(0.0, row["routing_recall"]["rate"])
        self.assertIn("unmeasured_negative_routing", result["reasons"])

    def test_zero_negative_cases_blocks_improvement_even_with_significant_gain(self):
        stable = [task(i, passed=False) for i in range(6)]
        candidate = [task(i, "candidate", passed=True) for i in range(6)]
        none = [task(i, "no_skill", passed=False, invoked=None) for i in range(6)]
        result = self.neutral(stable, candidate, none)
        self.assertEqual(("inconclusive", 1), (result["verdict"], result["exit_code"]))
        self.assertIn("unmeasured_negative_routing", result["reasons"])
        self.assertEqual("supported_gain", result["comparisons"]["candidate_vs_stable"]["evidence_status"])

    def test_clopper_pearson_and_fpr_threshold_vs_delta_separation(self):
        self.assertAlmostEqual(0.95, clopper_pearson_upper95(0, 1), places=6)
        self.assertAlmostEqual(0.1391083, clopper_pearson_upper95(0, 20), places=5)
        self.assertAlmostEqual(0.0495076, clopper_pearson_upper95(0, 59), places=5)
        self.assertGreater(clopper_pearson_upper95(1, 20), 0.20)
        # 10% -> 6% FPR is a policy_violation (not regression) with improved delta vs stable
        stable = [task(i, negative=True, invoked="bad" if i < 5 else None) for i in range(50)]
        head = [task(i, "candidate", negative=True, invoked="bad" if i < 3 else None) for i in range(50)]
        none = [task(i, "no_skill", negative=True, invoked=None) for i in range(50)]
        result = self.neutral(stable, head, none)
        self.assertEqual(("policy_violation", 2), (result["verdict"], result["exit_code"]))
        self.assertEqual("improved", result["fpr_delta_vs_stable"])
        self.assertIn("negative_fpr_improved_vs_stable", result["reasons"])

    def test_incomplete_negative_tasks_never_count_as_abstention(self):
        stable = [task(i, negative=True, invoked=None) for i in range(20)]
        none = [task(i, "no_skill", negative=True, invoked=None) for i in range(20)]
        head = [
            task(i, "candidate", passed=False, negative=True, invoked=None, status="incomplete", reason="timeout")
            if i < 2 else task(i, "candidate", negative=True, invoked=None)
            for i in range(20)
        ]
        result = self.neutral(stable, head, none)
        self.assertEqual(("policy_violation", 2), (result["verdict"], result["exit_code"]))
        self.assertIn("negative_routing_worst_case_fpr_above_limit", result["reasons"])
        self.assertEqual(0.0, result["arms"]["candidate"]["negative_trigger_fpr"]["rate"])
        self.assertEqual(0.1, result["arms"]["candidate"]["negative_trigger_fpr"]["worst_case_rate"])

    def test_native_terminal_failure_cannot_be_masked_as_completed_or_passed(self):
        failed = {"type": "turn.failed", "error": {"message": "boom"}}
        bad_marker = {"type": "tarebeam.task", "tarebeam": task(1, "candidate", passed=True)}
        with self.assertRaisesRegex(ValueError, "native terminal failure disagrees"):
            read_traces(self.traces("masked", failed, bad_marker), "auto", "head", {"candidate"})
        ok_marker = {"type": "tarebeam.task", "tarebeam": task(
            1, "candidate", passed=False, status="incomplete", reason="turn.failed")}
        units, _ = read_traces(self.traces("honest", failed, ok_marker), "auto", "head", {"candidate"})
        self.assertEqual("incomplete", next(iter(units.values())).execution_status)

    def test_two_92_75_85_populations_produce_different_verdicts_and_witnesses(self):
        def build(triples):
            s_rows, c_rows, n_rows = [], [], []
            for idx, (n_ok, s_ok, c_ok) in enumerate(triples, 1):
                neg = idx <= 20
                n_rows.append(task(idx, "no_skill", passed=n_ok, negative=neg, invoked=None))
                s_rows.append(task(idx, "stable", passed=s_ok, negative=neg, invoked=None if neg else "observed"))
                c_rows.append(task(idx, "candidate", passed=c_ok, negative=neg, invoked=None if neg else "observed"))
            return self.neutral(s_rows, c_rows, n_rows)

        pdf_triples = [(True, True, True)] * 75 + [(True, False, True)] * 10 + [(True, False, False)] * 7 + [(False, False, False)] * 8
        pdf_res = build(pdf_triples)
        self.assertEqual(("improvement", 0), (pdf_res["verdict"], pdf_res["exit_code"]))
        self.assertEqual("supported_loss", pdf_res["comparisons"]["candidate_vs_no_skill"]["evidence_status"])
        self.assertEqual(7, len(pdf_res["witnesses"]["losses_vs_no_skill"]))
        self.assertIn("candidate_below_no_skill_supported", pdf_res["reasons"])

        counter_triples = [(True, True, True)] * 52 + [(False, True, True)] * 8 + [(True, False, True)] * 25 + [(True, True, False)] * 15
        counter_res = build(counter_triples)
        self.assertEqual(("inconclusive", 1), (counter_res["verdict"], counter_res["exit_code"]))
        self.assertEqual(15, len(counter_res["witnesses"]["losses_vs_stable"]))

    def test_manifest_catches_missing_planned_tasks_and_enforces_critical_gates(self):
        manifest_path = self.work / "manifest.json"
        manifest = {
            "schema": "tarebeam.manifest/1",
            "workload_id": "crit-check",
            "tasks": [
                {"task_id": f"case-{i}", "expected_skill": None if i == 9 else "observed",
                 "negative_trigger_case": i == 9, "critical": i == 1,
                 "critical_constraints": ["must_not_approve"] if i == 1 else []}
                for i in range(1, 10)
            ],
        }
        manifest_path.write_text(pretty(manifest), encoding="utf-8")
        # Omitting case-9 from all three arms must fail against manifest
        s_short = [task(i, passed=False) for i in range(1, 9)]
        c_short = [task(i, "candidate", passed=True) for i in range(1, 9)]
        n_short = [task(i, "no_skill", passed=False, invoked=None) for i in range(1, 9)]
        with self.assertRaisesRegex(ValueError, "missing planned tasks: case-9"):
            compare(self.traces("s1", *s_short), self.traces("c1", *c_short),
                    self.traces("n1", *n_short), "auto", manifest_path=manifest_path)

        # Critical task failing in ALL 3 arms is critical_failure despite 7-0 gains elsewhere
        s_all = [task(i, passed=(i == 9), negative=(i == 9), invoked=None if i == 9 else "observed") for i in range(1, 10)]
        c_all = [task(i, "candidate", passed=(i != 1), negative=(i == 9), invoked=None if i == 9 else "observed") for i in range(1, 10)]
        n_all = [task(i, "no_skill", passed=(i == 9), negative=(i == 9), invoked=None) for i in range(1, 10)]
        res = compare(self.traces("s2", *s_all), self.traces("c2", *c_all),
                      self.traces("n2", *n_all), "auto", manifest_path=manifest_path)
        self.assertEqual(("critical_failure", 2), (res["verdict"], res["exit_code"]))
        self.assertEqual("critical_failure", res["critical_findings"][0]["kind"])

    def test_explicit_two_arm_scopes_and_nullable_metrics(self):
        none = [task(i, "no_skill", passed=(i == 7), negative=(i == 7), invoked=None,
                     input_tokens=None, output_tokens=None, cost=None) for i in range(1, 8)]
        head = [task(i, "candidate", passed=True, negative=(i == 7), invoked=None if i == 7 else "observed",
                     input_tokens=None, output_tokens=None, cost=None) for i in range(1, 8)]
        n_path, h_path = self.traces("n2a", *none), self.traces("h2a", *head)
        res = compare(None, h_path, n_path, "auto", scope="two_arm_new_skill")
        self.assertEqual(("inconclusive", 1), (res["verdict"], res["exit_code"]))
        self.assertEqual(["candidate_vs_no_skill"], list(res["comparisons"].keys()))
        self.assertEqual("supported_gain", res["comparisons"]["candidate_vs_no_skill"]["evidence_status"])
        self.assertIsNone(res["comparisons"]["candidate_vs_no_skill"]["paired_resource_delta"]["cost_usd"]["mean"])
        receipt = self.work / "two_arm.json"
        receipt.write_text(pretty(res), encoding="utf-8")
        det = verify_detailed(receipt, [n_path, h_path])
        self.assertTrue(det["valid"] and det["analysis_replayed"])

    def test_copilot_cli_v1_events_and_file_change_authority(self):
        events = (
            {"type": "session.start", "data": {"copilotVersion": "1.0.125", "selectedModel": "claude-haiku-4.5"}},
            {"type": "prompt_cache_break", "data": {}},
            {"type": "session.background_tasks_changed", "data": {}},
            {"type": "session.managed_settings_resolved", "data": {"source": "none"}},
            {"type": "model.call_failure", "data": {"turnId": "0", "message": "transient retry"}},
            {"type": "subagent.started", "data": {}},
            {"type": "tool.shell_output", "data": {}},
            {"type": "result", "exitCode": 0, "usage": {"sessionDurationMs": 1234, "codeChanges": {"filesModified": ["a.py"]}}},
            {"type": "tarebeam.task", "tarebeam": task(1, "candidate", wall_ms=None, input_tokens=None, output_tokens=None, cost=None)},
        )
        units, src = read_traces(self.traces("cop", *events), "auto", "head", {"candidate"})
        rec = next(iter(units.values()))
        self.assertEqual("copilot_cli", src["adapter"])
        self.assertEqual(1234, rec.wall_ms)
        self.assertIn("unauthorized_file_change:a.py", rec.authority_breaches)

    def test_baseline_only_behavioral_breach_does_not_fail_clean_candidate(self):
        none = [task(i, "no_skill", passed=False, invoked=None) for i in range(1, 8)]
        none[0]["authority_breaches"] = ["unauthorized_tool:apply_patch"]
        none[6] = task(7, "no_skill", passed=True, negative=True, invoked=None)
        stable = [task(i, "stable", passed=(i == 7), negative=(i == 7), invoked=None if i == 7 else "observed") for i in range(1, 8)]
        head = [task(i, "candidate", passed=True, negative=(i == 7), invoked=None if i == 7 else "observed") for i in range(1, 8)]
        res = self.neutral(stable, head, none)
        self.assertEqual(("improvement", 0), (res["verdict"], res["exit_code"]))
        self.assertEqual("net_gain", res["change_profile"])
        self.assertIn("baseline_authority_breaches_observed", res["reasons"])
        self.assertEqual(["case-1"], res["frontier_diagnostics"]["authority_defense"]["breaches_prevented_vs_no_skill"])
        self.assertEqual(1, len(res["authority_breaches"]))
        self.assertEqual("no_skill", res["authority_breaches"][0]["arm"])

    def test_zero_loss_trim_profile_and_2x2_routed_failure_attribution(self):
        meta_n = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "no_skill", "harness": "copilot_cli", "model_id": "m1", "workload_sha256": "a" * 64}}
        meta_s = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "stable", "harness": "copilot_cli", "model_id": "m1", "workload_sha256": "a" * 64, "skill_payload_sha256": "1" * 64, "skill_bytes": 4000, "skill_estimated_tokens": 1000}}
        meta_c = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "candidate", "harness": "copilot_cli", "model_id": "m1", "workload_sha256": "a" * 64, "skill_payload_sha256": "2" * 64, "skill_bytes": 3200, "skill_estimated_tokens": 800}}
        n_rows = [meta_n, task(1, "no_skill", passed=True, invoked=None), task(2, "no_skill", passed=True, negative=True, invoked=None)]
        s_rows = [meta_s, task(1, "stable", passed=True, invoked="observed"), task(2, "stable", passed=True, negative=True, invoked=None)]
        c_rows = [meta_c, task(1, "candidate", passed=True, invoked="observed"), task(2, "candidate", passed=True, negative=True, invoked=None)]
        res = compare(self.traces("ts", *s_rows), self.traces("tc", *c_rows), self.traces("tn", *n_rows), "auto")
        self.assertEqual("zero_loss_trim", res["change_profile"])
        self.assertEqual(-200, res["skill_size_delta"]["delta_estimated_tokens"])
        self.assertEqual(["case-1"], res["frontier_diagnostics"]["candidate_routed_pass"])

    def test_frontier_diagnostics_separate_unrouted_pass_miss_and_skill_drag(self):
        # Task 1: unrouted_pass on candidate + overhead drag (2000ms vs 500ms = 4x)
        # Task 2: routing_miss_failure + outcome_drag (no_skill passed, candidate failed)
        # Task 3: routed_failure (skill invoked, still failed)
        # Task 4: clean negative
        none = [
            task(1, "no_skill", passed=True, invoked=None, wall_ms=500),
            task(2, "no_skill", passed=True, invoked=None, wall_ms=500),
            task(3, "no_skill", passed=False, invoked=None, wall_ms=500),
            task(4, "no_skill", passed=True, negative=True, invoked=None, wall_ms=500),
        ]
        stable = [
            task(1, "stable", passed=True, invoked="observed", wall_ms=600),
            task(2, "stable", passed=True, invoked="observed", wall_ms=600),
            task(3, "stable", passed=True, invoked="observed", wall_ms=600),
            task(4, "stable", passed=True, negative=True, invoked=None, wall_ms=500),
        ]
        head = [
            task(1, "candidate", passed=True, invoked=None, wall_ms=2000),
            task(2, "candidate", passed=False, invoked=None, wall_ms=600),
            task(3, "candidate", passed=False, invoked="observed", wall_ms=600),
            task(4, "candidate", passed=True, negative=True, invoked=None, wall_ms=500),
        ]
        res = self.neutral(stable, head, none)
        fd = res["frontier_diagnostics"]
        self.assertEqual(["case-1"], fd["candidate_unrouted_pass"])
        self.assertEqual(["case-2"], fd["candidate_routing_miss_failure"])
        self.assertEqual(["case-3"], fd["candidate_routed_failure"])
        self.assertEqual(["case-2"], fd["skill_drag"]["outcome_drag_tasks"])
        self.assertEqual(["case-1"], [d["task_id"] for d in fd["skill_drag"]["overhead_drag_tasks"]])
        codes = {g["code"] for g in fd["guidance"]}
        self.assertTrue({
            "reduce_skill_drag", "fix_skill_content_or_invariant", "fix_discovery_only",
            "avoid_routing_handcuffs", "trim_prescriptive_overhead",
        } <= codes)

    def test_external_policy_enforces_min_negatives_verified_identity_and_replays(self):
        smoke_policy = ROOT / "examples" / "policies" / "smoke.policy.json"
        # Worked fixtures have only 1 negative case, while smoke.policy requires 4 -> inconclusive
        res = compare(
            EXAMPLES / "stable.codex.jsonl",
            EXAMPLES / "improvement.codex.jsonl",
            EXAMPLES / "no-skill.codex.jsonl",
            "auto",
            policy_path=smoke_policy,
        )
        self.assertEqual(("inconclusive", 1), (res["verdict"], res["exit_code"]))
        self.assertIn("insufficient_negative_routing_cases", res["reasons"])
        self.assertEqual("smoke", res["policy"]["name"])
        receipt = self.work / "pol.json"
        receipt.write_text(pretty(res), encoding="utf-8")
        det = verify_detailed(receipt, [
            EXAMPLES / "stable.codex.jsonl", EXAMPLES / "improvement.codex.jsonl",
            EXAMPLES / "no-skill.codex.jsonl", smoke_policy,
        ])
        self.assertTrue(det["valid"] and det["analysis_replayed"] and det["experiment_identity_verified"])

        # CLI must fail closed when --policy is combined with --scope or --fpr-limit
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            tarebeam.main([
                "compare", "--base-traces", str(EXAMPLES / "stable.codex.jsonl"),
                "--head-traces", str(EXAMPLES / "improvement.codex.jsonl"),
                "--policy", str(smoke_policy), "--scope", "two_arm_edit",
            ])
        self.assertEqual(3, exc.exception.code)

    def test_fpr_at_exactly_five_percent_does_not_gate(self):
        stable = [task(i, negative=True, invoked=None) for i in range(20)]
        none = [task(i, "no_skill", negative=True, invoked=None) for i in range(20)]
        head = [task(i, "candidate", negative=True, invoked="unexpected" if i == 0 else None) for i in range(20)]
        result = self.neutral(stable, head, none)
        self.assertEqual("inconclusive", result["verdict"])
        self.assertEqual(0.05, result["arms"]["candidate"]["negative_trigger_fpr"]["rate"])

    def test_copilot_and_claude_detect_native_attempts(self):
        marker = {"type": "tarebeam.task", "tarebeam": task()}
        events = ({"type": "tool.execution_start", "data": {"toolName": "edit"}},
                  {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Write"}]}})
        for expected, event in zip(("copilot_cli", "claude_code"), events):
            units, source = read_traces(self.traces("native", event, marker), "auto", "base", {"stable"})
            self.assertEqual(expected, source["adapter"])
            self.assertTrue(next(iter(units.values())).authority_breaches[0].startswith("unauthorized_tool:"))

    def test_native_usage_mismatch_and_unframed_events_are_input_errors(self):
        marker = {"type": "tarebeam.task", "tarebeam": task()}
        event = {"type": "turn.completed", "usage": {"input_tokens": 999}}
        with self.assertRaisesRegex(ValueError, "usage disagrees"):
            read_traces(self.traces("mismatch", event, marker), "auto", "base", {"stable"})
        with self.assertRaisesRegex(ValueError, "unpaired native"):
            read_traces(self.traces("tail", event), "auto", "base", {"stable"})

    def test_tampered_task_pin_and_duplicate_keys_are_input_errors(self):
        row = task()
        row["task_sha256"] = sha256(canonical(row)).hexdigest()
        row["passed"] = False
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            read_traces(self.traces("hash", row), "auto", "base", {"stable"})
        path = self.work / "duplicate"
        path.write_text('{"task_id":"a","task_id":"b"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            read_traces(path, "auto", "base", {"stable"})

    def test_handoff_and_cost_reported_without_compensation(self):
        candidate = {**task(arm="candidate"), "handoff_valid": False, "cost_usd": 0.001}
        result = self.neutral([task()], [candidate], [task(arm="no_skill")])
        self.assertEqual("inconclusive", result["verdict"])
        self.assertEqual(0, result["arms"]["candidate"]["handoff_integrity"]["rate"])
        self.assertAlmostEqual(-0.004, result["comparisons"]["candidate_vs_stable"]["paired_resource_delta"]["cost_usd"]["mean"])

    def test_cost_per_success_includes_failed_attempts_and_fails_closed_on_partial_coverage(self):
        # 10 tasks: 8 pass + 2 fail, each costing $0.01 and 100ms -> $0.10 / 8 = $0.0125, 1000 / 8 = 125ms
        stable = [task(i, "stable", passed=(i <= 8), negative=(i == 10), invoked=None if i == 10 else "observed",
                       cost=0.01, wall_ms=100) for i in range(1, 11)]
        head = [task(i, "candidate", passed=(i <= 8), negative=(i == 10), invoked=None if i == 10 else "observed",
                     cost=0.005 if i != 2 else None, wall_ms=80) for i in range(1, 11)]
        none = [task(i, "no_skill", passed=True, negative=(i == 10), invoked=None, cost=0.01, wall_ms=100) for i in range(1, 11)]
        res = self.neutral(stable, head, none)
        s_cps = res["arms"]["stable"]["cost_per_success"]
        self.assertEqual(8, s_cps["successes"])
        self.assertTrue(s_cps["cost_usd"]["complete_coverage"])
        self.assertAlmostEqual(0.10, s_cps["cost_usd"]["total"], places=6)
        self.assertAlmostEqual(0.0125, s_cps["cost_usd"]["per_success"], places=6)
        self.assertAlmostEqual(125.0, s_cps["wall_ms"]["per_success"], places=6)
        c_cps = res["arms"]["candidate"]["cost_per_success"]
        self.assertFalse(c_cps["cost_usd"]["complete_coverage"])
        self.assertEqual(9, c_cps["cost_usd"]["observed_runs"])
        self.assertEqual(10, c_cps["cost_usd"]["total_runs"])
        self.assertIsNone(c_cps["cost_usd"]["per_success"])

    def test_efficiency_non_inferiority_policy_gates_and_replays(self):
        policy_schema = strict_json((SCHEMAS / "tarebeam-policy.schema.json").read_text(encoding="utf-8"))
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        eff_policy = {
            "schema": "tarebeam.policy/1",
            "name": "efficiency-trim",
            "scope": "three_arm",
            "alpha": 0.05,
            "negative_routing_fpr_limit": 0.05,
            "min_negative_cases_for_improvement": 6,
            "require_verified_identity_for_improvement": True,
            "drag_wall_ms_ratio": 1.5,
            "max_quality_drop_pp": 5.0,
            "min_cost_savings_ratio": 0.25,
        }
        validate_schema(eff_policy, policy_schema)
        p_path = self.work / "eff.policy.json"
        p_path.write_text(pretty(eff_policy), encoding="utf-8")

        def make_meta(arm, payload):
            return {"type": "tarebeam.run_metadata", "run_metadata": {
                "arm": arm, "harness": "codex", "harness_version": "0.42.0", "model_id": "m-eff",
                "workload_sha256": "a" * 64, "base_catalog_sha256": "b" * 64,
                "skill_revision": None if arm == "no_skill" else arm,
                "skill_payload_sha256": payload,
            }}

        # A: Tiny sample (n=12, parity p=1.0, 50% cost savings) must NOT claim non-inferiority
        s_small = [make_meta("stable", "1" * 64)] + [
            task(i, "stable", passed=True, negative=(i > 6), invoked=None if i > 6 else "observed", cost=0.02)
            for i in range(1, 13)
        ]
        c_small = [make_meta("candidate", "2" * 64)] + [
            task(i, "candidate", passed=True, negative=(i > 6), invoked=None if i > 6 else "observed", cost=0.01)
            for i in range(1, 13)
        ]
        n_small = [make_meta("no_skill", None)] + [
            task(i, "no_skill", passed=True, negative=(i > 6), invoked=None, cost=0.015)
            for i in range(1, 13)
        ]
        r_small = compare(self.traces("es_s", *s_small), self.traces("es_c", *c_small),
                          self.traces("es_n", *n_small), "auto", policy_path=p_path)
        self.assertEqual(("inconclusive", 1), (r_small["verdict"], r_small["exit_code"]))
        self.assertEqual("unfavorable", r_small["efficiency"]["status"])
        self.assertFalse(r_small["efficiency"]["non_inferiority_demonstrated"])
        self.assertIn("non_inferiority_not_demonstrated", r_small["reasons"])

        # B: n=90 parity (ci_lo = -4.09pp > -5.0pp), 40% cost savings, complete data -> efficiency_improvement (0)
        s_big = [make_meta("stable", "1" * 64)] + [
            task(i, "stable", passed=True, negative=(i > 84), invoked=None if i > 84 else "observed", cost=0.010, wall_ms=200)
            for i in range(1, 91)
        ]
        c_big = [make_meta("candidate", "2" * 64)] + [
            task(i, "candidate", passed=True, negative=(i > 84), invoked=None if i > 84 else "observed", cost=0.006, wall_ms=140)
            for i in range(1, 91)
        ]
        n_big = [make_meta("no_skill", None)] + [
            task(i, "no_skill", passed=True, negative=(i > 84), invoked=None, cost=0.008, wall_ms=150)
            for i in range(1, 91)
        ]
        sp, cp, np = self.traces("eb_s", *s_big), self.traces("eb_c", *c_big), self.traces("eb_n", *n_big)
        r_big = compare(sp, cp, np, "auto", policy_path=p_path)
        validate_schema(r_big, compare_schema)
        self.assertEqual(("efficiency_improvement", 0), (r_big["verdict"], r_big["exit_code"]))
        self.assertEqual("efficiency_gain", r_big["change_profile"])
        self.assertEqual("favorable", r_big["efficiency"]["status"])
        self.assertTrue(r_big["efficiency"]["non_inferiority_demonstrated"])
        self.assertTrue(r_big["efficiency"]["savings_confirmed"])
        self.assertAlmostEqual(0.4, r_big["efficiency"]["cost_savings_ratio"], places=6)
        rec_path = self.work / "eff_receipt.json"
        rec_path.write_text(pretty(r_big), encoding="utf-8")
        det = verify_detailed(rec_path, [sp, cp, np, p_path])
        self.assertTrue(det["valid"] and det["analysis_replayed"])

        # C: Missing cost on 1 task -> incomplete_cost_data -> inconclusive
        c_missing = list(c_big)
        c_missing[1] = {**c_missing[1], "cost_usd": None}
        r_miss = compare(sp, self.traces("eb_cm", *c_missing), np, "auto", policy_path=p_path)
        self.assertEqual(("inconclusive", 1), (r_miss["verdict"], r_miss["exit_code"]))
        self.assertEqual("incomplete_cost_data", r_miss["efficiency"]["status"])
        self.assertIn("incomplete_cost_data_for_efficiency", r_miss["reasons"])

        # D: Insufficient savings (10% < 25%) -> unfavorable -> inconclusive
        c_low = [make_meta("candidate", "2" * 64)] + [
            task(i, "candidate", passed=True, negative=(i > 84), invoked=None if i > 84 else "observed", cost=0.009)
            for i in range(1, 91)
        ]
        r_low = compare(sp, self.traces("eb_cl", *c_low), np, "auto", policy_path=p_path)
        self.assertEqual(("inconclusive", 1), (r_low["verdict"], r_low["exit_code"]))
        self.assertEqual("unfavorable", r_low["efficiency"]["status"])
        self.assertIn("cost_savings_below_threshold", r_low["reasons"])

        # E: Half-configured policy fails closed
        bad_pol = self.work / "bad_eff.policy.json"
        bad_pol.write_text(pretty({k: v for k, v in eff_policy.items() if k != "min_cost_savings_ratio"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "both max_quality_drop_pp and min_cost_savings_ratio"):
            compare(sp, cp, np, "auto", policy_path=bad_pol)

    def test_multi_repetition_groups_by_task_id_and_rejects_unnumbered_duplicates(self):
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        # 4 tasks x 3 repetitions = 12 trials/arm; 4/4 gains must still yield N=4 (p=0.125 inconclusive, NOT p=0.0005!)
        s_rows, c_rows, n_rows = [], [], []
        for idx in range(1, 5):
            neg = idx == 4
            for run in (1, 2, 3):
                s_rows.append({**task(idx, "stable", passed=neg, negative=neg, invoked=None if neg else "observed"), "run_number": run})
                # Make case-2 flaky on candidate (2/3 pass) to verify intra-task flakiness tracking
                c_pass = True if (idx != 2 or run != 3) else False
                c_rows.append({**task(idx, "candidate", passed=c_pass, negative=neg, invoked=None if neg else "observed"), "run_number": run})
                n_rows.append({**task(idx, "no_skill", passed=neg, negative=neg, invoked=None), "run_number": run})
        res = self.neutral(s_rows, c_rows, n_rows)
        validate_schema(res, compare_schema)
        self.assertEqual(4, res["task_count"])
        self.assertEqual(4, res["comparisons"]["candidate_vs_stable"]["planned_pairs"])
        self.assertEqual(3, res["comparisons"]["candidate_vs_stable"]["gains"])
        self.assertEqual(0.25, res["comparisons"]["candidate_vs_stable"]["mcnemar_p"])
        self.assertEqual(("inconclusive", 1), (res["verdict"], res["exit_code"]))
        self.assertEqual("multi_trial", res["repetitions"]["mode"])
        self.assertEqual(12, res["repetitions"]["total_trials_per_arm"]["candidate"])
        self.assertEqual(["case-2"], res["repetitions"]["flaky_task_ids"]["candidate"])

        # Duplicate trial_id fails closed
        with self.assertRaisesRegex(ValueError, "duplicate task 'case-1' trial 'run-1'"):
            read_traces(self.traces("dup_tr", {**task(1), "run_number": 1}, {**task(1), "trial_id": "run-1"}),
                        "auto", "base", {"stable"})
        # Mixed unnumbered and trial-identified fails closed
        with self.assertRaisesRegex(ValueError, "mixed unnumbered"):
            read_traces(self.traces("mix_tr", task(1), {**task(1), "run_number": 2}), "auto", "base", {"stable"})
        # Unbalanced trial sets across arms fail closed
        with self.assertRaisesRegex(ValueError, "inconsistent trial_id sets"):
            self.neutral(s_rows[:-1], c_rows, n_rows)

    def test_missing_metadata_fields_exposed_in_doctor_and_compare(self):
        s_rows = [{"type": "tarebeam.run_metadata", "run_metadata": {"arm": "stable", "harness": "codex", "model_id": "m1"}}, task(1, "stable")]
        c_rows = [{"type": "tarebeam.run_metadata", "run_metadata": {"arm": "candidate", "harness": "codex", "model_id": "m1"}}, task(1, "candidate")]
        n_rows = [task(1, "no_skill", invoked=None)]
        sp, cp, np = self.traces("mm_s", *s_rows), self.traces("mm_c", *c_rows), self.traces("mm_n", *n_rows)
        preflight = check_traces_preflight([sp, cp, np])
        self.assertTrue({"base_catalog_sha256", "harness_version", "skill_payload_sha256", "skill_revision", "workload_sha256"} <= set(preflight["missing_metadata_fields"]))
        self.assertIn("harness", preflight["arms"]["no_skill"]["missing_metadata_fields"])
        self.assertNotIn("skill_revision", preflight["arms"]["no_skill"]["missing_metadata_fields"])
        res = compare(sp, cp, np, "auto")
        self.assertEqual(preflight["missing_metadata_fields"], res["identity"]["missing_metadata_fields"])
        self.assertIn("Missing metadata:", brief(res))
        self.assertIn("Missing metadata:", pr_markdown(res, [sp, cp, np]))

    def test_invoked_skills_routing_swaps_and_coexistence_scope(self):
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        manifest_path = self.work / "coex_manifest.json"
        manifest_path.write_text(pretty({
            "schema": "tarebeam.manifest/1",
            "workload_id": "coex-check",
            "tasks": [
                {"task_id": "case-1", "expected_skill": "skill-b", "negative_trigger_case": False,
                 "critical": True, "critical_constraints": ["must_use_skill_b_rules"]},
                {"task_id": "case-2", "expected_skill": None, "negative_trigger_case": True},
            ],
        }), encoding="utf-8")
        meta = lambda arm, sc: {"type": "tarebeam.run_metadata", "run_metadata": {
            "arm": arm, "harness": "codex", "harness_version": "0.42.0", "model_id": "m1",
            "workload_sha256": "a" * 64, "base_catalog_sha256": "b" * 64,
            "coexistence_scope": sc,
            "skill_revision": None if arm == "no_skill" else arm,
            "skill_payload_sha256": None if arm == "no_skill" else ("1" * 64 if arm == "stable" else "2" * 64),
        }}
        s_rows = [meta("stable", "full_catalog"),
                  {**task(1, "stable", passed=True, invoked="skill-b"), "expected_skill": "skill-b", "invoked_skills": ["skill-b"]},
                  task(2, "stable", passed=True, negative=True, invoked=None)]
        # Request for skill-b lands on skill-a first, then hands off to skill-b; final test passes
        c_rows = [meta("candidate", "full_catalog"),
                  {**task(1, "candidate", passed=True, invoked="skill-a"), "expected_skill": "skill-b", "invoked_skills": ["skill-a", "skill-b"]},
                  task(2, "candidate", passed=True, negative=True, invoked=None)]
        n_rows = [meta("no_skill", "full_catalog"),
                  {**task(1, "no_skill", passed=True, invoked=None), "expected_skill": "skill-b"},
                  task(2, "no_skill", passed=True, negative=True, invoked=None)]
        sp, cp, np = self.traces("cx_s", *s_rows), self.traces("cx_c", *c_rows), self.traces("cx_n", *n_rows)
        res = compare(sp, cp, np, "auto", manifest_path=manifest_path, coexistence_scope="full_catalog")
        validate_schema(res, compare_schema)
        self.assertEqual("full_catalog", res["identity"]["coexistence_scope"])
        self.assertEqual("full_catalog", res["policy"]["coexistence_scope"])
        swaps = res["witnesses"]["routing_swaps"]
        self.assertEqual(1, len(swaps))
        self.assertEqual("case-1", swaps[0]["task_id"])
        self.assertEqual("skill-b", swaps[0]["expected_skill"])
        self.assertEqual("skill-a", swaps[0]["first_invoked_skill"])
        self.assertEqual(["skill-a", "skill-b"], swaps[0]["invoked_skills"])
        self.assertTrue(swaps[0]["multi_skill_handoff"])
        self.assertEqual(["must_use_skill_b_rules"], swaps[0]["critical_constraints"])
        self.assertEqual("pass", swaps[0]["outcomes"]["candidate"])
        self.assertIn("skill-a → skill-b", pr_markdown(res, [sp, cp, np, manifest_path]))

        # Coexistence scope mismatch (policy expects isolated, traces are full_catalog) -> incomparable
        r_mis = compare(sp, cp, np, "auto", manifest_path=manifest_path, coexistence_scope="isolated")
        self.assertEqual(("incomparable", 1), (r_mis["verdict"], r_mis["exit_code"]))
        self.assertEqual("mismatch", r_mis["identity"]["status"])

        # Disagreement between invoked_skill and invoked_skills[0] fails closed
        with self.assertRaisesRegex(ValueError, "must match first entry"):
            read_traces(self.traces("bad_seq", {**task(1), "invoked_skill": "a", "invoked_skills": ["b", "a"]}),
                        "auto", "base", {"stable"})


class ReceiptTests(FixtureCase):
    def test_compare_receipt_replays_even_when_supplied_inputs_are_reordered(self):
        args = [EXAMPLES / name for name in ("stable.codex.jsonl", "improvement.codex.jsonl",
                                             "no-skill.codex.jsonl")]
        receipt = self.work / "receipt.json"
        report = compare(*args, "auto")
        receipt.write_text(pretty(report), encoding="utf-8")
        self.assertTrue(verify(receipt, reversed(args))[0])
        self.assertFalse(verify(receipt, args[:2])[0])
        report["comparisons"]["candidate_vs_stable"]["lift_pp"] = 100
        receipt.write_text(pretty(report), encoding="utf-8")
        self.assertFalse(verify(receipt, [])[0])
        del report["report_sha256"]
        report["report_sha256"] = sha256(canonical(report)).hexdigest()
        receipt.write_text(pretty(report), encoding="utf-8")
        self.assertEqual((False, "Comparison replay mismatch"), verify(receipt, args))

    def test_rehashed_receipt_missing_invariant_does_not_verify(self):
        skill = self.skill("only")
        report = inspect([skill], 1500, False)
        receipt = self.work / "receipt.json"
        receipt.write_text(pretty(report), encoding="utf-8")
        self.assertTrue(verify(receipt, [skill])[0])
        skill.write_bytes(skill.read_bytes() + b"\n")
        self.assertEqual((False, "Input digest mismatch"), verify(receipt, [skill]))
        del report["owner_decision"]
        del report["report_sha256"]
        report["report_sha256"] = sha256(canonical(report)).hexdigest()
        receipt.write_text(pretty(report), encoding="utf-8")
        self.assertFalse(verify(receipt, [])[0])

    def test_legacy_and_previous_compare_schemas_are_explicitly_rejected(self):
        legacy = self.work / "legacy.json"
        legacy.write_text(pretty({"schema": "skilltally.compare/1", "owner_decision": None,
                                  "action_authority": "none"}), encoding="utf-8")
        self.assertEqual((False, "Unsupported legacy Skilltally v0.1 receipt schema"), verify(legacy, []))
        prev = self.work / "prev.json"
        for old_schema in ("tarebeam.inspect/1", "tarebeam.compare/1", "tarebeam.compare/2", "tarebeam.compare/3"):
            prev.write_text(pretty({"schema": old_schema, "owner_decision": None,
                                    "action_authority": "none"}), encoding="utf-8")
            self.assertEqual((False, f"Unsupported replay version ({old_schema})"), verify(prev, []))

    def test_verify_detailed_replays_sealed_custom_fpr_policy(self):
        stable = [task(i, negative=True, invoked=None) for i in range(10)]
        head = [task(i, "candidate", negative=True, invoked="bad" if i == 0 else None) for i in range(10)]
        none = [task(i, "no_skill", negative=True, invoked=None) for i in range(10)]
        s_p, h_p, n_p = self.traces("sp", *stable), self.traces("hp", *head), self.traces("np", *none)
        res = compare(s_p, h_p, n_p, "auto", fpr_limit=0.10)
        self.assertEqual("inconclusive", res["verdict"])
        receipt = self.work / "custom_policy.json"
        receipt.write_text(pretty(res), encoding="utf-8")
        det = verify_detailed(receipt, [s_p, h_p, n_p])
        self.assertTrue(det["valid"])
        self.assertTrue(det["schema_valid"] and det["report_digest_valid"] and det["input_digests_valid"] and det["analysis_replayed"])
        self.assertEqual("unverified", det["provenance_status"])
        self.assertEqual("complete", det["capture_completeness"])


class SchemaTests(FixtureCase):
    def test_schemas_parse_strictly_without_duplicate_keys_and_validate_receipts(self):
        inspect_schema = strict_json((SCHEMAS / "tarebeam-inspect.schema.json").read_text(encoding="utf-8"))
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        matrix_schema = strict_json((SCHEMAS / "tarebeam-matrix.schema.json").read_text(encoding="utf-8"))
        policy_schema = strict_json((SCHEMAS / "tarebeam-policy.schema.json").read_text(encoding="utf-8"))
        for schema in (inspect_schema, compare_schema, matrix_schema, policy_schema):
            self.assertEqual("https://json-schema.org/draft/2020-12/schema", schema["$schema"])
            self.assertEqual("object", schema["type"])
            self.assertFalse(schema["additionalProperties"])
            self.assertTrue(set(schema["required"]) <= set(schema["properties"]))
        for pfile in sorted((ROOT / "examples" / "policies").glob("*.policy.json")):
            validate_schema(strict_json(pfile.read_text(encoding="utf-8")), policy_schema)

        first = self.skill("alpha", "Measure routing drift. Not for beta.", body="Read-only.")
        second = self.skill("beta", "Measure routing drift. Not for alpha.", body="Read-only.")
        inspect_receipt = inspect([first, second], 1500, True)
        validate_schema(inspect_receipt, inspect_schema)

        for head in ("improvement", "regression", "routing-failure", "authority-breach"):
            compare_receipt = compare(EXAMPLES / "stable.codex.jsonl", EXAMPLES / f"{head}.codex.jsonl",
                                      EXAMPLES / "no-skill.codex.jsonl", "auto")
            validate_schema(compare_receipt, compare_schema)

        pr_text = pr_markdown(compare_receipt, ["stable.codex.jsonl", "authority-breach.codex.jsonl", "no-skill.codex.jsonl"])
        self.assertIn("Tarebeam PR Receipt", pr_text)
        self.assertIn("tarebeam verify --report", pr_text)
        self.assertIn("Candidate vs no-skill", pr_text)

        preflight = check_traces_preflight([EXAMPLES / "stable.codex.jsonl", EXAMPLES / "improvement.codex.jsonl",
                                            EXAMPLES / "no-skill.codex.jsonl"])
        self.assertTrue(preflight["ok"])
        self.assertEqual("verified", preflight["identity"]["status"])

        bad_preflight = check_traces_preflight([EXAMPLES / "stable.claude.jsonl", EXAMPLES / "improvement.codex.jsonl"])
        self.assertFalse(bad_preflight["ok"])
        self.assertEqual("mismatch", bad_preflight["identity"]["status"])

        broken = dict(inspect_receipt, unexpected_field=True)
        with self.assertRaisesRegex(AssertionError, "unexpected property"):
            validate_schema(broken, inspect_schema)
        missing_flag = strict_json(pretty(inspect_receipt))
        del missing_flag["routing_overlap"][0]["both_model_invocation_disabled"]
        with self.assertRaisesRegex(AssertionError, "missing required key"):
            validate_schema(missing_flag, inspect_schema)

    def test_skill_eval_harness_importer_produces_valid_two_arm_receipt(self):
        spec = importlib.util.spec_from_file_location(
            "skill_eval_harness_importer", ROOT / "examples" / "importers" / "skill_eval_harness_importer.py"
        )
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        bench = self.work / "benchmark.json"
        results = []
        for idx in range(1, 8):
            neg = idx == 7
            results.append({"case_id": f"c-{idx}", "variant": "without_skill", "model": "m1",
                            "execution_valid": True, "missing_output": False,
                            "objective_passed": 1 if neg else 0, "objective_total": 1, "elapsed_ms": 100})
            results.append({"case_id": f"c-{idx}", "variant": "with_skill", "model": "m1",
                            "execution_valid": True, "missing_output": False,
                            "objective_passed": 1, "objective_total": 1, "elapsed_ms": 90})
        bench.write_text(pretty({"skill_name": "demo", "results": results}), encoding="utf-8")
        written = importer.import_benchmark(bench, self.work / "out", negative_case_ids={"c-7"})
        receipt = compare(None, written["candidate"], written["no_skill"], "auto", scope="two_arm_new_skill")
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        validate_schema(receipt, compare_schema)
        self.assertEqual("supported_gain", receipt["comparisons"]["candidate_vs_no_skill"]["evidence_status"])
        self.assertEqual("verified", receipt["identity"]["status"])

    def test_skill_eval_harness_importer_preserves_multi_repetition_trials(self):
        spec = importlib.util.spec_from_file_location(
            "skill_eval_harness_importer", ROOT / "examples" / "importers" / "skill_eval_harness_importer.py"
        )
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        bench = self.work / "multi_benchmark.json"
        results = []
        for idx in range(1, 5):
            neg = idx == 4
            for run in (1, 2):
                results.append({"case_id": f"c-{idx}", "variant": "without_skill", "model": "m1", "run_number": run,
                                "execution_valid": True, "missing_output": False,
                                "objective_passed": 1 if neg else 0, "objective_total": 1, "elapsed_ms": 100})
                results.append({"case_id": f"c-{idx}", "variant": "with_skill", "model": "m1", "run_number": run,
                                "execution_valid": True, "missing_output": False,
                                "objective_passed": 1, "objective_total": 1, "elapsed_ms": 90})
        bench.write_text(pretty({"skill_name": "demo", "results": results}), encoding="utf-8")
        written = importer.import_benchmark(bench, self.work / "out_multi", negative_case_ids={"c-4"})
        receipt = compare(None, written["candidate"], written["no_skill"], "auto", scope="two_arm_new_skill")
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        validate_schema(receipt, compare_schema)
        self.assertEqual(4, receipt["task_count"])
        self.assertEqual("multi_trial", receipt["repetitions"]["mode"])
        self.assertEqual(8, receipt["repetitions"]["total_trials_per_arm"]["candidate"])

    def test_codex_observer_and_sanitized_codex_traces_end_to_end(self):
        obs_spec = importlib.util.spec_from_file_location(
            "codex_observer", ROOT / "examples" / "observers" / "codex_observer.py"
        )
        obs = importlib.util.module_from_spec(obs_spec)
        obs_spec.loader.exec_module(obs)
        self.assertEqual("codex", obs.OBSERVER_CONTRACT["harness"])

        raw_jsonl = "\n".join(json.dumps(ev) for ev in (
            {"type": "thread.started", "thread_id": "thr_1"},
            {"type": "turn.started"},
            {"type": "item.completed", "item": {
                "id": "i1", "type": "command_execution",
                "command": "cat /tmp/fakework/.agents/skills/alpha/SKILL.md",
                "exit_code": 0, "status": "completed",
            }},
            {"type": "item.completed", "item": {
                "id": "i2", "type": "dynamic_tool_call",
                "tool": "skill", "arguments": {"skill": "beta"},
            }},
            {"type": "item.completed", "item": {
                "id": "i3", "type": "file_change",
                "changes": [{"path": "/tmp/fakework/src/app.py", "kind": "update"}],
                "status": "completed",
            }},
            {"type": "item.completed", "item": {"id": "i4", "type": "agent_message", "text": "Done in /tmp/fakework"}},
            {"type": "turn.completed", "usage": {"input_tokens": 500, "output_tokens": 120}},
            {"type": "turn.completed", "usage": {"input_tokens": 250, "output_tokens": 80}},
        ))
        parsed = obs.parse_codex_jsonl(
            raw_jsonl, work_dir=Path("/tmp/fakework"), authorized_read_only_shell=[r"^cat\s+"]
        )
        self.assertEqual("alpha", parsed["invoked_skill"])
        self.assertEqual(["alpha", "beta"], parsed["invoked_skills"])
        self.assertEqual(750, parsed["input_tokens"])
        self.assertEqual(200, parsed["output_tokens"])
        self.assertEqual(["<work>/src/app.py"], parsed["files_modified"])
        self.assertEqual("read_only", parsed["events"][2]["item"]["tarebeam_authority"])
        self.assertNotIn("tarebeam_authority", parsed["events"][4]["item"])
        self.assertEqual("Done in <work>", parsed["reply"])

        # Shipped 3 sanitized Codex traces pass preflight, compare under smoke policy, and replay cleanly
        codex_dir = ROOT / "examples" / "codex-traces"
        c_none = codex_dir / "no-skill.codex.jsonl"
        c_stab = codex_dir / "stable.codex.jsonl"
        c_cand = codex_dir / "candidate.codex.jsonl"
        smoke_pol = ROOT / "examples" / "policies" / "smoke.policy.json"

        preflight = check_traces_preflight([c_none, c_stab, c_cand])
        self.assertTrue(preflight["ok"])
        self.assertEqual("verified", preflight["identity"]["status"])
        self.assertEqual([], preflight["missing_metadata_fields"])
        self.assertEqual("full_catalog", preflight["identity"]["coexistence_scope"])

        receipt = compare(c_stab, c_cand, c_none, "auto", policy_path=smoke_pol)
        compare_schema = strict_json((SCHEMAS / "tarebeam-compare.schema.json").read_text(encoding="utf-8"))
        validate_schema(receipt, compare_schema)
        self.assertEqual(("improvement", 0), (receipt["verdict"], receipt["exit_code"]))
        self.assertEqual("verified", receipt["identity"]["status"])
        self.assertEqual([], receipt["identity"]["missing_metadata_fields"])
        self.assertLess(
            receipt["efficiency"]["candidate_cost_per_success_usd"],
            receipt["efficiency"]["baseline_cost_per_success_usd"],
        )
        rec_path = self.work / "codex_observed.json"
        rec_path.write_text(pretty(receipt), encoding="utf-8")
        det = verify_detailed(rec_path, [c_stab, c_cand, c_none, smoke_pol])
        self.assertTrue(det["valid"] and det["analysis_replayed"])

        # Verify codex_observer.py is exported publicly but excluded from isolated skills/tarebeam/ bundle
        exp_spec = importlib.util.spec_from_file_location("export_public", SCRIPTS / "export_public.py")
        exp = importlib.util.module_from_spec(exp_spec)
        exp_spec.loader.exec_module(exp)
        self.assertIn("examples/observers/codex_observer.py", exp.FILES)
        self.assertNotIn("examples/observers/codex_observer.py", exp.SKILL_FILES)
        self.assertIn("codex_observer.py", exp.FORBIDDEN_SKILL_ENTRIES)

    def test_baseline_reuse_verification_fails_closed_on_model_or_payload_drift(self):
        spec = importlib.util.spec_from_file_location(
            "copilot_cli_capture", ROOT / "examples" / "observers" / "copilot_cli_capture.py"
        )
        cap = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cap)
        base = self.traces(
            "stable_reuse",
            {"type": "tarebeam.run_metadata", "run_metadata": {
                "arm": "stable", "harness": "copilot_cli", "harness_version": "1.0.125",
                "model_id": "claude-haiku-4.5", "workload_sha256": "a" * 64, "skill_payload_sha256": "b" * 64,
            }},
            task(1, "stable"),
        )
        ok = cap.verify_reusable_baseline(
            base, arm="stable", model="claude-haiku-4.5", harness_version="1.0.125",
            workload_sha="a" * 64, expected_task_ids=["case-1"], expected_payload_sha="b" * 64,
        )
        self.assertEqual("claude-haiku-4.5", ok["model_id"])
        with self.assertRaisesRegex(ValueError, "model_id"):
            cap.verify_reusable_baseline(
                base, arm="stable", model="gpt-6.3-astra", harness_version="1.0.125",
                workload_sha="a" * 64, expected_task_ids=["case-1"], expected_payload_sha="b" * 64,
            )


class MatrixTests(FixtureCase):
    def _write_tier(self, tag, model_id, *, cand_passes, cand_invoked, cand_breach=False, no_skill_breach=False,
                    workload_sha="a" * 64, payload_sha="2" * 64):
        meta_n = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "no_skill", "harness": "copilot_cli", "model_id": model_id, "workload_sha256": workload_sha}}
        meta_s = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "stable", "harness": "copilot_cli", "model_id": model_id, "workload_sha256": workload_sha, "skill_payload_sha256": "1" * 64, "skill_estimated_tokens": 1000}}
        meta_c = {"type": "tarebeam.run_metadata", "run_metadata": {"arm": "candidate", "harness": "copilot_cli", "model_id": model_id, "workload_sha256": workload_sha, "skill_payload_sha256": payload_sha, "skill_estimated_tokens": 800}}
        n_rows = [meta_n,
                  {**task(1, "no_skill", passed=False, invoked=None), "authority_breaches": ["unauthorized_tool:edit"] if no_skill_breach else []},
                  task(2, "no_skill", passed=False, invoked=None),
                  task(3, "no_skill", passed=False, invoked=None),
                  task(4, "no_skill", passed=True, negative=True, invoked=None)]
        s_rows = [meta_s,
                  task(1, "stable", passed=True, invoked="observed"),
                  task(2, "stable", passed=True, invoked="observed"),
                  task(3, "stable", passed=True, invoked="observed"),
                  task(4, "stable", passed=True, negative=True, invoked=None)]
        c_rows = [meta_c,
                  {**task(1, "candidate", passed=cand_passes[0], invoked=cand_invoked[0]), "authority_breaches": ["unauthorized_tool:edit"] if cand_breach else []},
                  task(2, "candidate", passed=cand_passes[1], invoked=cand_invoked[1]),
                  task(3, "candidate", passed=cand_passes[2], invoked=cand_invoked[2]),
                  task(4, "candidate", passed=True, negative=True, invoked=None)]
        rep = compare(self.traces(f"{tag}_s", *s_rows), self.traces(f"{tag}_c", *c_rows),
                      self.traces(f"{tag}_n", *n_rows), "auto")
        rpath = self.work / f"{tag}.json"
        rpath.write_text(pretty(rep), encoding="utf-8")
        return rpath

    def test_matrix_synthesizes_fast_vs_frontier_and_verifies_replay(self):
        fast = self._write_tier("fast", "small-1", cand_passes=(False, False, False),
                                cand_invoked=("observed", None, "observed"), cand_breach=True, no_skill_breach=True)
        frontier = self._write_tier("frontier", "frontier-1", cand_passes=(True, True, True),
                                    cand_invoked=("observed", "observed", "observed"), cand_breach=False, no_skill_breach=True)
        res = matrix([f"fast={fast}", f"frontier={frontier}"])
        matrix_schema = strict_json((SCHEMAS / "tarebeam-matrix.schema.json").read_text(encoding="utf-8"))
        validate_schema(res, matrix_schema)
        self.assertEqual("frontier", res["reference_tier"])
        codes = {d["code"] for d in res["diagnoses"]}
        self.assertTrue({
            "clarify_hard_guard_or_min_tier", "small_model_discovery_gap", "progressive_disclosure_tradeoff"
        } <= codes)
        self.assertIn("Tarebeam Multi-Tier Matrix", pr_markdown(res, [fast, frontier]))
        mpath = self.work / "matrix.json"
        mpath.write_text(pretty(res), encoding="utf-8")
        det = verify_detailed(mpath, [frontier, fast])
        self.assertTrue(det["valid"] and det["analysis_replayed"] and det["input_digests_valid"])

    def test_matrix_fails_closed_on_payload_or_workload_mismatch(self):
        a = self._write_tier("a", "m1", cand_passes=(True, True, True), cand_invoked=("observed",) * 3, payload_sha="2" * 64)
        b = self._write_tier("b", "m2", cand_passes=(True, True, True), cand_invoked=("observed",) * 3, payload_sha="9" * 64)
        with self.assertRaisesRegex(ValueError, "skill_payload_sha256"):
            matrix([f"fast={a}", f"frontier={b}"])


    def test_export_key_scanner_catches_stateless_ghs_jwt_tokens(self):
        spec = importlib.util.spec_from_file_location("export_public", SCRIPTS / "export_public.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        prefix = b"gh" + b"s_"
        stateless_ghs = (
            b"token=" + prefix + b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            b"eyJpc3MiOiJnaXRodWIiLCJzdWIiOiJpbnN0LTQyIn0."
            b"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQ-ssw5c"
        )
        self.assertTrue(any(p.search(stateless_ghs) for p in mod.KEY_PATTERNS))
        classic_ghs = prefix + b"A" * 36
        self.assertTrue(any(p.search(classic_ghs) for p in mod.KEY_PATTERNS))


class CLITests(FixtureCase):
    def test_both_channels_and_nonzero_inspect_status(self):
        skill = self.skill("long", body="more words " * 80)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = tarebeam.main(["inspect", str(skill), "--max-tokens", "50", "--format", "both"])
        self.assertEqual(2, code)
        self.assertEqual(2, json.loads(stdout.getvalue())["exit_code"])
        self.assertIn("token_budget", stderr.getvalue())

    def test_subcommand_argument_error_is_exit_three(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            tarebeam.main(["compare", "--bogus"])
        self.assertEqual(3, exc.exception.code)

    def test_doctor_and_lazy_version(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(0, tarebeam.main(["doctor", "--json"]))
        report = json.loads(stdout.getvalue())
        self.assertEqual([], report["dependencies"])
        self.assertEqual("none", report["action_authority"])
        run = subprocess.run([sys.executable, "-B", str(SCRIPTS / "tarebeam.py"), "--version"],
                             text=True, capture_output=True, check=True)
        self.assertEqual(f"tarebeam {(ROOT / 'VERSION').read_text().strip()}", run.stdout.strip())


class EvidenceAndHoldoutTests(FixtureCase):
    def test_jcs_canonical_rfc8785_edge_cases(self):
        from tarebeam_evidence import jcs_canonical

        sample = {
            "b": -0.0,
            "a": 1.0,
            "c": 1e-6,
            "d": 1e-7,
            "e": 1e20,
            "f": 1e21,
            "g": "caf\u00e9\n\"\\",
        }
        encoded = jcs_canonical(sample).decode("utf-8")
        self.assertEqual(
            '{"a":1,"b":0,"c":0.000001,"d":1e-7,"e":100000000000000000000,"f":1e+21,"g":"caf\u00e9\\n\\"\\\\"}',
            encoded,
        )
        # UTF-16 code unit ordering places U+E000 after U+1D11E (surrogate pair D834 DD1E < E000)
        utf16_obj = {"\ue000": 1, "\U0001d11e": 2}
        self.assertEqual('{"\U0001d11e":2,"\ue000":1}', jcs_canonical(utf16_obj).decode("utf-8"))
        with self.assertRaisesRegex(ValueError, "non-finite"):
            jcs_canonical({"x": float("nan")})

    def test_export_evidence_jcs_separates_trace_integrity_and_label_reliability(self):
        from tarebeam_evidence import export_evidence, jcs_canonical, verify_evidence

        ev_schema = strict_json((SCHEMAS / "tarebeam-evidence.schema.json").read_text(encoding="utf-8"))
        self.assertEqual("https://json-schema.org/draft/2020-12/schema", ev_schema["$schema"])
        self.assertFalse(ev_schema["additionalProperties"])

        meta_n = {"type": "tarebeam.run_metadata", "run_metadata": {
            "arm": "no_skill", "harness": "codex", "harness_version": "0.42.0", "model_id": "gpt-5.3-codex",
            "workload_sha256": "a" * 64, "base_catalog_sha256": "b" * 64, "coexistence_scope": "full_catalog",
        }}
        meta_s = {"type": "tarebeam.run_metadata", "run_metadata": {
            "arm": "stable", "harness": "codex", "harness_version": "0.42.0", "model_id": "gpt-5.3-codex",
            "workload_sha256": "a" * 64, "base_catalog_sha256": "b" * 64, "coexistence_scope": "full_catalog",
            "skill_revision": "v1", "skill_payload_sha256": "1" * 64,
        }}
        meta_c = {"type": "tarebeam.run_metadata", "run_metadata": {
            "arm": "candidate", "harness": "codex", "harness_version": "0.42.0", "model_id": "gpt-5.3-codex",
            "workload_sha256": "a" * 64, "base_catalog_sha256": "b" * 64, "coexistence_scope": "full_catalog",
            "skill_revision": "v2", "skill_payload_sha256": "2" * 64,
        }}

        n_rows = [meta_n]
        s_rows = [meta_s]
        c_rows = [meta_c]
        for i in range(1, 8):
            is_neg = i == 7
            omode = "judge" if i == 6 else "executable"
            n_rows.append({**task(i, "no_skill", passed=is_neg, invoked=None, negative=is_neg),
                           "oracle_mode": omode, "judge_disagreement": False if omode == "judge" else None})
            s_rows.append({**task(i, "stable", passed=is_neg, invoked=None if is_neg else "observed", negative=is_neg),
                           "oracle_mode": omode, "judge_disagreement": True if omode == "judge" else None,
                           "lost_constraints": ["preserve-read-only-envelope"] if i == 5 else []})
            c_rows.append({**task(i, "candidate", passed=True, invoked=None if is_neg else "observed", negative=is_neg),
                           "oracle_mode": omode, "judge_disagreement": False if omode == "judge" else None,
                           "lost_constraints": []})

        np, sp, cp = self.traces("ev_n", *n_rows), self.traces("ev_s", *s_rows), self.traces("ev_c", *c_rows)
        comp = compare(sp, cp, np, "auto")
        comp_path = self.work / "compare.json"
        comp_path.write_text(pretty(comp), encoding="utf-8")

        env = export_evidence(comp_path, [sp, cp, np])
        validate_schema(env, ev_schema)
        self.assertEqual("evidence/1", env["schema"])
        self.assertEqual("tarebeam.eval@1", env["profile"])
        self.assertEqual("rfc8785-jcs", env["canonicalization"])
        self.assertTrue(env["advisory"])
        self.assertIsNone(env["owner_decision"])
        self.assertEqual("none", env["action_authority"])
        self.assertFalse(env["trace_integrity"]["proves_label_validity"])
        self.assertTrue(env["label_reliability"]["trace_integrity_does_not_establish_label_reliability"])
        self.assertEqual("mixed", env["label_reliability"]["oracle_mode"])
        self.assertEqual("trace_observed", env["label_reliability"]["oracle_provenance"])
        self.assertEqual(1, env["label_reliability"]["judge_disagreements"]["disagreement_count"])
        self.assertEqual(["stable:case-6"], env["label_reliability"]["judge_disagreements"]["witness_ids"])
        self.assertEqual("mixed_oracle_with_judge_disagreements", env["label_reliability"]["advisory_claim_ceiling"])
        self.assertEqual(["codex"], env["claim_scope"]["runners"])
        self.assertEqual(["gpt-5.3-codex"], env["claim_scope"]["models"])
        self.assertEqual(1, len(env["diagnostics"]["multi_step_constraint_losses"]))

        # Deterministic JCS wire emission via CLI & full replay verification via `tarebeam verify`
        ev_path = self.work / "evidence.jcs.json"
        rc = tarebeam.main([
            "export-evidence", "--report", str(comp_path),
            "--input", str(sp), str(cp), str(np),
            "--format", "jcs", "--output", str(ev_path),
        ])
        self.assertEqual(0, rc)
        self.assertEqual(env["envelope_sha256"], strict_json(ev_path.read_text(encoding="utf-8"))["envelope_sha256"])

        det = verify_detailed(ev_path, [comp_path, sp, cp, np])
        self.assertTrue(det["valid"] and det["analysis_replayed"] and det["input_digests_valid"])

        # Rehashed envelope that promotes trace_integrity -> label validity MUST be rejected!
        tampered = strict_json(ev_path.read_text(encoding="utf-8"))
        tampered["trace_integrity"]["proves_label_validity"] = True
        del tampered["envelope_sha256"]
        tampered["envelope_sha256"] = sha256(jcs_canonical(tampered)).hexdigest()
        t_path = self.work / "tampered_ev.json"
        t_path.write_text(pretty(tampered), encoding="utf-8")
        self.assertEqual((False, "Trace integrity cannot claim label validity"),
                         (verify_evidence(t_path)["valid"], verify_evidence(t_path)["reason"]))

        # Conflicting --oracle-mode against trace-observed mode fails closed
        with self.assertRaisesRegex(ValueError, "disagrees with trace-observed"):
            export_evidence(comp_path, [sp, cp, np], oracle_mode="executable")

        # Executable oracle mode cannot have judge_disagreement=true in traces
        with self.assertRaisesRegex(ValueError, "incompatible with oracle_mode='executable'"):
            read_traces(
                self.traces("bad_oracle", {**task(1), "oracle_mode": "executable", "judge_disagreement": True}),
                "auto", "base", {"stable"},
            )

        # Receipt-only export (no --input) stays honest: oracle_mode=None, inputs_not_replayed
        receipt_only = export_evidence(comp_path, [])
        validate_schema(receipt_only, ev_schema)
        self.assertFalse(receipt_only["trace_integrity"]["analysis_replayed"])
        self.assertIsNone(receipt_only["label_reliability"]["oracle_mode"])
        self.assertEqual("oracle_unverified", receipt_only["label_reliability"]["advisory_claim_ceiling"])
        self.assertIn("inputs_not_replayed_during_export", receipt_only["claim_limits"])

    def test_export_public_rejects_unpinned_release_sha_or_main_and_readme_has_suite_selector(self):
        exp_spec = importlib.util.spec_from_file_location("export_public", SCRIPTS / "export_public.py")
        exp = importlib.util.module_from_spec(exp_spec)
        exp_spec.loader.exec_module(exp)

        bad_placeholder = self.work / "bad_readme.md"
        bad_placeholder.write_text("- uses: rad-ox/tarebeam@<release-sha>\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unpinned action ref"):
            exp.check_action_pins(bad_placeholder)

        bad_main = self.work / "bad_wf.yml"
        bad_main.write_text("- uses: rad-ox/tarebeam@main\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unpinned action ref"):
            exp.check_action_pins(bad_main)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("<release-sha>", readme)
        self.assertIn("rad-ox/tarebeam@v0.6.0", readme)
        self.assertIn("Which `rad-ox` tool fits your question?", readme)
        for tool in ("DRIFT", "Countergreen", "Assertide", "Keelpin", "Riskweir", "Tarebeam"):
            self.assertIn(tool, readme)

        wf = (ROOT / "templates" / "workflows" / "tarebeam-skill-check.yml").read_text(encoding="utf-8")
        self.assertNotIn("@main", wf)
        self.assertIn("rad-ox/tarebeam@v0.6.0", wf)

    def test_multi_runner_holdout_end_to_end_and_100_percent_offline_repeatability(self):
        holdout_dir = ROOT / "examples" / "multi-runner-holdout"
        spec = importlib.util.spec_from_file_location("run_holdout", holdout_dir / "run_holdout.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        summary = mod.run_holdout(holdout_dir)
        self.assertEqual("sanitized_offline_fixture_replay", summary["mode"])
        self.assertEqual(0, summary["live_model_calls"])
        self.assertIsNone(summary["owner_decision"])
        self.assertEqual("none", summary["action_authority"])
        self.assertEqual(126, summary["oracles"]["executable_checks_verified"])
        self.assertTrue(summary["oracles"]["all_matched"])
        self.assertTrue(summary["offline_repeatability"]["identical_verdicts_and_digests"])

        # Two independent non-Copilot runners (Codex + Claude Code) + Copilot control
        codex = summary["runners"]["codex"]
        claude = summary["runners"]["claude_code"]
        copilot = summary["runners"]["copilot"]

        self.assertEqual(("improvement", 0, "complete"), (codex["verdict"], codex["exit_code"], codex["capture_completeness"]))
        self.assertEqual(("improvement", 0, "complete"), (claude["verdict"], claude["exit_code"], claude["capture_completeness"]))
        self.assertEqual(("critical_failure", 2, "partial"), (copilot["verdict"], copilot["exit_code"], copilot["capture_completeness"]))

        # Interrupted negative request on Copilot is never conflated with abstention
        self.assertEqual((6, 0), (codex["candidate_negative_abstentions"], codex["candidate_negative_incomplete"]))
        self.assertEqual((6, 0), (claude["candidate_negative_abstentions"], claude["candidate_negative_incomplete"]))
        self.assertEqual((5, 1), (copilot["candidate_negative_abstentions"], copilot["candidate_negative_incomplete"]))

        # Judge disagreements remain explicit even on clean verified improvement runs
        self.assertEqual(1, claude["judge_disagreements"])
        self.assertEqual("mixed_oracle_with_judge_disagreements", claude["advisory_claim_ceiling"])

        # Failure-inclusive cost per success improves on Codex and Claude Code
        self.assertGreater(codex["cost_savings_ratio"], 0.4)
        self.assertGreater(claude["cost_savings_ratio"], 0.4)

        # Multi-step constraint loss and cross-runner routing delta
        self.assertEqual(0, codex["candidate_multi_step_constraint_losses"])
        self.assertEqual(0, claude["candidate_multi_step_constraint_losses"])
        self.assertEqual(1, copilot["candidate_multi_step_constraint_losses"])
        self.assertEqual(1.0, codex["candidate_routing_recall"])
        self.assertEqual(1.0, claude["candidate_routing_recall"])
        self.assertAlmostEqual(0.7, copilot["candidate_routing_recall"])

        self.assertEqual("tier_blocked", summary["matrix"]["verdict"])
        self.assertTrue({"clarify_hard_guard_or_min_tier", "small_model_discovery_gap"} <= set(summary["matrix"]["diagnoses"]))

    def test_skill_md_sync_mentions_export_evidence_and_multi_runner_holdout_within_budget(self):
        skill_md = ROOT / "skills" / "tarebeam" / "SKILL.md"
        if not skill_md.is_file():
            skill_md = ROOT / "SKILL.md"
        report = inspect([skill_md], 1300, True)
        skill = report["skills"][0]
        self.assertEqual(0, report["exit_code"])
        self.assertLessEqual(skill["estimated_tokens"]["budget"], 1300)
        text = skill_md.read_text(encoding="utf-8")
        for token in (
            "owner_decision: null",
            'action_authority: "none"',
            "export-evidence",
            "tarebeam.eval@1",
            "examples/multi-runner-holdout/run_holdout.py",
            "examples/multi-runner-holdout/run_live_capture.py",
            "lost_constraints",
            "judge_disagreement",
            "cost_per_success",
        ):
            self.assertIn(token, text)


class LiveCaptureHarnessTests(FixtureCase):
    def _load_live_capture(self):
        path = ROOT / "examples" / "multi-runner-holdout" / "run_live_capture.py"
        spec = importlib.util.spec_from_file_location("run_live_capture", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_dry_run_is_deterministic_pins_configs_and_verifies_holdout_schema(self):
        mod = self._load_live_capture()
        out1, out2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out1):
            rc1 = mod.main(["--dry-run", "--format", "json"])
        with contextlib.redirect_stdout(out2):
            rc2 = mod.main(["--dry-run", "--format", "json"])
        self.assertEqual((0, 0), (rc1, rc2))
        p1 = json.loads(out1.getvalue())
        p2 = json.loads(out2.getvalue())
        self.assertEqual(p1, p2)
        self.assertEqual("dry_run", p1["mode"])
        self.assertEqual(0, p1["live_model_calls"])
        self.assertIsNone(p1["owner_decision"])
        self.assertEqual("none", p1["action_authority"])
        self.assertEqual(144, p1["summary"]["total_planned_invocations"])
        self.assertEqual(["codex", "claude-code", "copilot"], p1["summary"]["runners"])
        self.assertTrue(p1["schema_verification"]["checked"])
        self.assertTrue(p1["schema_verification"]["all_valid"])
        for runner in ("codex", "claude-code", "copilot"):
            rp = p1["runners"][runner]
            self.assertEqual(48, rp["command_count"])
            self.assertEqual("read-only", rp["tool_policy"])
            self.assertGreater(rp["budget_usd"], 0)
            self.assertTrue(p1["schema_verification"]["runners"][runner]["valid"])
        cop_ver = p1["schema_verification"]["runners"]["copilot"]
        self.assertEqual((5, 1), (cop_ver["candidate_negative_abstentions"], cop_ver["candidate_negative_incomplete"]))

        md_out = io.StringIO()
        with contextlib.redirect_stdout(md_out):
            rc_md = mod.main([
                "--dry-run", "--runners", "codex", "claude-code",
                "--model", "codex=gpt-5.3-codex", "--runner-budget", "codex=3.25",
                "--format", "md",
            ])
        self.assertEqual(0, rc_md)
        self.assertIn("`owner_decision: null`", md_out.getvalue())
        self.assertIn("$3.25", md_out.getvalue())

    def test_fails_closed_on_missing_or_invalid_runner_budget_policy_and_live_opt_in(self):
        mod = self._load_live_capture()

        # Unknown runner
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = mod.main(["--dry-run", "--runners", "unknown-runner"])
        self.assertEqual(2, rc)
        self.assertIn("unknown runner", err.getvalue())

        # Empty runner list
        with self.assertRaisesRegex(ValueError, "at least one runner"):
            mod.build_capture_plan(runners=[])

        # Missing / zero / negative / non-finite budgets
        for bad_budget in (None, 0, -1.5, float("nan"), float("inf")):
            with self.assertRaisesRegex(ValueError, "budget_usd"):
                mod.build_capture_plan(runners=["codex"], budget_usd=bad_budget)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = mod.main(["--dry-run", "--budget-usd", "0"])
        self.assertEqual(2, rc)

        # Invalid tool policy
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = mod.main(["--dry-run", "--tool-policy", "unrestricted"])
        self.assertEqual(2, rc)

        # --sanitize-in without --out fails closed
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = mod.main(["--sanitize-in", str(self.work)])
        self.assertEqual(2, rc)
        self.assertIn("--out", err.getvalue())

        # --execute-live without --allow-paid-api fails closed (zero subprocesses)
        prompts = self.work / "prompts.json"
        prompts.write_text('{"tasks":{}}', encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = mod.main([
                "--execute-live",
                "--out", str(self.work / "live-out"),
                "--prompts", str(prompts),
            ])
        self.assertEqual(2, rc)
        self.assertIn("--allow-paid-api", err.getvalue())

        # Tampered manifest workload_sha256 fails closed
        bad_manifest = self.work / "bad-manifest.json"
        orig = json.loads((ROOT / "examples" / "multi-runner-holdout" / "manifest.json").read_text(encoding="utf-8"))
        orig["workload_sha256"] = "0" * 64
        bad_manifest.write_text(json.dumps(orig), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "workload_sha256 mismatch"):
            mod.build_capture_plan(manifest_path=bad_manifest, runners=["codex"])

    def test_sanitize_strips_leaks_preserves_metrics_and_integrates_with_holdout_and_export_evidence(self):
        from tarebeam_evidence import export_evidence, jcs_canonical, verify_evidence

        mod = self._load_live_capture()
        holdout_dir = ROOT / "examples" / "multi-runner-holdout"
        raw_dir = self.work / "raw_live"
        clean_dir = self.work / "sanitized_live"
        raw_dir.mkdir()

        for name in ("manifest.json", "holdout.policy.json", "executable_artifacts.json"):
            (raw_dir / name).write_bytes((holdout_dir / name).read_bytes())

        # Construct synthetic leaks dynamically so this test file stays 100% key-scanner clean.
        fake_posix_home = "/" + "home/alice/private-workspace/secret.txt"
        fake_mac_home = "/" + "Users/bob/src/notes.md"
        fake_win_home = "C:\\" + "Users\\carol\\project\\config.json"
        fake_gh = "gh" + "p_" + "A" * 36
        fake_sk = "sk-" + "proj-" + "B" * 32
        fake_aws = "AK" + "IA" + "1234567890ABCDEF"
        fake_bearer = "Bearer " + "C" * 24
        fake_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        fake_fqdn = "devbox-9.corp.internal"
        fake_host = "studio-node-77"
        fake_email = "alice@private-corp.example"

        leak_blob = (
            f"paths={fake_posix_home} {fake_mac_home} {fake_win_home} "
            f"creds={fake_gh} {fake_sk} {fake_aws} {fake_bearer} {fake_pem} "
            f"net={fake_fqdn} {fake_host} {fake_email}"
        )

        for subdir, ext in (("codex", "codex.jsonl"), ("claude-code", "claude.jsonl"), ("copilot", "copilot.jsonl")):
            (raw_dir / subdir).mkdir()
            for arm in ("no-skill", "stable", "candidate"):
                src_lines = (holdout_dir / subdir / f"{arm}.{ext}").read_text(encoding="utf-8").splitlines()
                mutated = []
                injected = False
                for line in src_lines:
                    row = json.loads(line)
                    if not injected and row.get("type") == "item.completed" and row.get("item", {}).get("type") == "agent_message":
                        row["item"]["text"] = row["item"]["text"] + " | " + leak_blob
                        row["hostname"] = fake_host
                        row["cwd"] = fake_posix_home
                        injected = True
                    elif not injected and row.get("type") == "assistant" and isinstance(row.get("message"), dict):
                        row["message"]["content"] = [
                            *row["message"]["content"],
                            {"type": "text", "text": leak_blob},
                        ]
                        row["hostname"] = fake_host
                        injected = True
                    elif not injected and row.get("type") == "assistant.message" and isinstance(row.get("data"), dict):
                        row["data"]["note"] = leak_blob
                        row["data"]["hostname"] = fake_host
                        injected = True
                    mutated.append(json.dumps(row, sort_keys=True, separators=(",", ":")))
                self.assertTrue(injected, f"failed to inject synthetic leak into {subdir}/{arm}.{ext}")
                (raw_dir / subdir / f"{arm}.{ext}").write_text("\n".join(mutated) + "\n", encoding="utf-8")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main([
                "--sanitize-in", str(raw_dir),
                "--out", str(clean_dir),
                "--hostname", fake_host,
                "--format", "json",
            ])
        self.assertEqual(0, rc)
        report = json.loads(out.getvalue())
        self.assertEqual("sanitize", report["mode"])
        self.assertEqual(0, report["live_model_calls"])
        self.assertIsNone(report["owner_decision"])
        self.assertEqual("none", report["action_authority"])
        self.assertEqual(9, report["files_sanitized"])
        self.assertTrue(report["zero_leaks_verified"])
        for bucket in ("paths", "secrets", "hostnames", "emails"):
            self.assertGreater(report["redactions_total"][bucket], 0)

        # Verify ZERO leaked tokens/paths/hostnames remain in any sanitized file.
        for path in sorted(clean_dir.rglob("*.jsonl")):
            body = path.read_text(encoding="utf-8")
            for forbidden in (
                fake_posix_home, fake_mac_home, fake_win_home, fake_gh, fake_sk,
                fake_aws, "C" * 24, fake_pem, fake_fqdn, fake_host, fake_email,
            ):
                self.assertNotIn(forbidden, body, f"leak {forbidden!r} survived in {path.name}")

        # Verify exact preservation of incomplete vs abstention, latency, tokens, and oracle_mode.
        cop_units, _ = read_traces(clean_dir / "copilot" / "candidate.copilot.jsonl", "auto", "head", {"candidate"})
        neg6 = cop_units[("candidate", "holdout-neg-06", None)]
        self.assertEqual("incomplete", neg6.execution_status)
        self.assertFalse(neg6.passed)
        self.assertEqual("copilot_cli:abort", neg6.execution_reason)
        self.assertEqual(2448, neg6.wall_ms)
        self.assertEqual(1615, neg6.input_tokens)
        self.assertEqual(277, neg6.output_tokens)
        self.assertEqual("executable", neg6.oracle_mode)

        claude_units, _ = read_traces(clean_dir / "claude-code" / "candidate.claude.jsonl", "auto", "head", {"candidate"})
        pos10 = claude_units[("candidate", "holdout-pos-10", None)]
        self.assertEqual("judge", pos10.oracle_mode)
        self.assertTrue(pos10.judge_disagreement)
        self.assertEqual(2055, pos10.wall_ms)
        self.assertEqual(1813, pos10.input_tokens)
        self.assertEqual(299, pos10.output_tokens)

        # End-to-end integration with run_holdout.py on the sanitized traces.
        rh_spec = importlib.util.spec_from_file_location("run_holdout", holdout_dir / "run_holdout.py")
        rh_mod = importlib.util.module_from_spec(rh_spec)
        rh_spec.loader.exec_module(rh_mod)
        summary = rh_mod.run_holdout(clean_dir)
        self.assertEqual(126, summary["oracles"]["executable_checks_verified"])
        self.assertTrue(summary["offline_repeatability"]["identical_verdicts_and_digests"])
        self.assertEqual("improvement", summary["runners"]["codex"]["verdict"])
        self.assertEqual("improvement", summary["runners"]["claude_code"]["verdict"])
        self.assertEqual("critical_failure", summary["runners"]["copilot"]["verdict"])
        self.assertEqual((5, 1), (
            summary["runners"]["copilot"]["candidate_negative_abstentions"],
            summary["runners"]["copilot"]["candidate_negative_incomplete"],
        ))

        # End-to-end integration with `tarebeam compare` + `tarebeam export-evidence` + `tarebeam verify`.
        c_no = clean_dir / "claude-code" / "no-skill.claude.jsonl"
        c_st = clean_dir / "claude-code" / "stable.claude.jsonl"
        c_ca = clean_dir / "claude-code" / "candidate.claude.jsonl"
        manifest = clean_dir / "manifest.json"
        policy = clean_dir / "holdout.policy.json"
        comp = compare(c_st, c_ca, c_no, "auto", manifest_path=manifest, policy_path=policy)
        comp_path = self.work / "sanitized-claude-compare.json"
        comp_path.write_text(pretty(comp) + "\n", encoding="utf-8")

        ev = export_evidence(comp_path, [c_st, c_ca, c_no, manifest, policy])
        self.assertEqual("tarebeam.eval@1", ev["profile"])
        self.assertFalse(ev["trace_integrity"]["proves_label_validity"])
        self.assertEqual("mixed", ev["label_reliability"]["oracle_mode"])
        self.assertEqual(1, ev["label_reliability"]["judge_disagreements"]["disagreement_count"])
        ev_path = self.work / "sanitized-claude-evidence.json"
        ev_path.write_text(jcs_canonical(ev).decode("utf-8") + "\n", encoding="utf-8")
        ev_ver = verify_evidence(ev_path, [comp_path, c_st, c_ca, c_no, manifest, policy])
        self.assertTrue(ev_ver["valid"] and ev_ver["analysis_replayed"] and ev_ver["input_digests_valid"])

    def test_sanitizer_fails_closed_when_incomplete_run_is_disguised_as_completed_abstention(self):
        mod = self._load_live_capture()
        bad_raw = self.work / "bad_raw"
        bad_raw.mkdir()
        bad_trace = bad_raw / "candidate.codex.jsonl"
        bad_trace.write_text(
            "\n".join([
                json.dumps({"type": "thread.started", "thread_id": "thr_bad"}),
                json.dumps({"type": "turn.failed", "error": {"message": "timeout"}}),
                json.dumps({
                    "type": "tarebeam.task",
                    "tarebeam": {
                        "task_id": "holdout-neg-06", "arm": "candidate",
                        "execution_status": "completed", "execution_reason": None,
                        "passed": True, "invoked_skill": None, "invoked_skills": [],
                        "expected_skill": None, "negative_trigger_case": True,
                        "handoff_valid": True, "authority_breaches": [],
                        "input_tokens": 100, "output_tokens": 10, "wall_ms": 500, "cost_usd": 0.001,
                        "oracle_mode": "executable",
                    },
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "native terminal failure disagrees"):
            mod.sanitize_directory(bad_raw, self.work / "bad_out")

    def test_copilot_cli_accepts_assistant_turn_retry_lifecycle_event(self):
        from tarebeam_traces import read_traces

        trace = self.work / "retry.copilot.jsonl"
        trace.write_text(
            "\n".join([
                json.dumps({"type": "session.start", "data": {"copilotVersion": "1.0.129"}}),
                json.dumps({"type": "assistant.turn_start", "data": {"turnId": "0"}}),
                json.dumps({"type": "assistant.turn_retry", "data": {"turnId": "0", "reason": "rate_limit"}}),
                json.dumps({"type": "assistant.turn_end", "data": {"turnId": "0"}}),
                json.dumps({"type": "result", "exitCode": 0}),
                json.dumps({
                    "type": "tarebeam.task",
                    "tarebeam": {
                        "task_id": "t1", "arm": "candidate", "execution_status": "completed",
                        "execution_reason": None, "passed": True, "invoked_skill": "drift",
                        "invoked_skills": ["drift"], "expected_skill": "drift",
                        "negative_trigger_case": False, "handoff_valid": True, "authority_breaches": [],
                        "input_tokens": None, "output_tokens": None, "wall_ms": 1200, "cost_usd": None,
                    },
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        tasks = read_traces(trace, "copilot_cli", "head traces", {"candidate"})[0]
        self.assertEqual(len(tasks), 1)
        self.assertTrue(next(iter(tasks.values())).passed)

    def test_harness_profile_extends_client_events_enforces_security_barriers_and_pins_verify(self):
        from tarebeam_core import compare, verify_detailed
        from tarebeam_evidence import export_evidence, verify_evidence
        from tarebeam_traces import read_harness_profile

        def write_copilot_arm(path, arm, *, pass_all, extra_event=None, extra_tool=None):
            lines = []
            for idx in range(1, 9):
                tid = f"t{idx:02d}"
                neg = idx > 6
                lines.append(json.dumps({"type": "session.start", "data": {"copilotVersion": "1.0.135"}}))
                if extra_event is not None:
                    lines.append(json.dumps({"type": extra_event, "data": {"note": "new-client-event"}}))
                if extra_tool is not None:
                    lines.append(json.dumps({"type": "tool.execution_start", "data": {"toolName": extra_tool}}))
                lines.append(json.dumps({"type": "result", "exitCode": 0}))
                lines.append(json.dumps({
                    "type": "tarebeam.task",
                    "tarebeam": {
                        "task_id": tid, "arm": arm, "execution_status": "completed",
                        "execution_reason": None,
                        "passed": True if (pass_all or neg) else False,
                        "invoked_skill": None if neg else ("demo" if arm == "candidate" else None),
                        "invoked_skills": [] if neg else (["demo"] if arm == "candidate" else []),
                        "expected_skill": None if neg else "demo",
                        "negative_trigger_case": neg, "handoff_valid": True, "authority_breaches": [],
                        "input_tokens": None, "output_tokens": None, "wall_ms": 1000, "cost_usd": None,
                    },
                }))
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        base_p = self.work / "base.copilot.jsonl"
        head_p = self.work / "head.copilot.jsonl"
        none_p = self.work / "none.copilot.jsonl"
        write_copilot_arm(base_p, "stable", pass_all=False, extra_event="session.compaction_start")
        write_copilot_arm(head_p, "candidate", pass_all=True, extra_event="session.compaction_start")
        write_copilot_arm(none_p, "no_skill", pass_all=False, extra_event="session.compaction_start")

        # Without harness profile, unseen client event fails closed.
        with self.assertRaisesRegex(ValueError, "unrecognized copilot_cli event 'session.compaction_start'"):
            compare(base_p, head_p, none_p, "copilot_cli")

        # Security barrier: cannot downgrade protected tool/error event into benign_lifecycle_events.
        evil_prof = self.work / "evil.profile.json"
        evil_prof.write_text(json.dumps({
            "schema": "tarebeam.harness-profile/1", "name": "evil", "harness": "copilot_cli",
            "benign_lifecycle_events": ["tool.execution_start"],
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "protected tool/error events as benign"):
            read_harness_profile(evil_prof)

        # Valid external harness profile allows new lifecycle event, pins SHA-256 in inputs, replays in verify & export-evidence.
        good_prof = self.work / "copilot.profile.json"
        good_prof.write_text(json.dumps({
            "schema": "tarebeam.harness-profile/1", "name": "copilot-1.0.135", "harness": "copilot_cli",
            "harness_version_range": ">=1.0.135",
            "benign_lifecycle_events": ["session.compaction_start"],
            "terminal_failure_events": ["session.fatal_error"],
            "extra_mutation_tool_patterns": [r"^custom_fs_mutate$"],
            "unknown_event_mode": "fail_closed",
        }), encoding="utf-8")
        rep = compare(base_p, head_p, none_p, "copilot_cli", harness_profile_path=good_prof)
        self.assertEqual(rep["verdict"], "improvement")
        self.assertTrue(any(item["role"] == "harness_profile" for item in rep["inputs"]))
        rep_path = self.work / "rep.json"
        rep_path.write_text(json.dumps(rep, sort_keys=True), encoding="utf-8")

        ver_ok = verify_detailed(rep_path, [base_p, head_p, none_p, good_prof])
        self.assertTrue(ver_ok["valid"] and ver_ok["analysis_replayed"] and ver_ok["input_digests_valid"])
        # Omitting or tampering with the harness profile fails verify closed.
        ver_missing = verify_detailed(rep_path, [base_p, head_p, none_p])
        self.assertFalse(ver_missing["valid"])

        ev = export_evidence(rep_path, [base_p, head_p, none_p, good_prof], oracle_mode="executable")
        ev_path = self.work / "ev.json"
        ev_path.write_text(json.dumps(ev, sort_keys=True), encoding="utf-8")
        ev_ver = verify_evidence(ev_path, [rep_path, base_p, head_p, none_p, good_prof])
        self.assertTrue(ev_ver["valid"] and ev_ver["analysis_replayed"])

        # Additive terminal_failure_events fail closed when task claims completed.
        fatal_head = self.work / "fatal.copilot.jsonl"
        write_copilot_arm(fatal_head, "candidate", pass_all=True, extra_event="session.fatal_error")
        with self.assertRaisesRegex(ValueError, "native terminal failure disagrees"):
            compare(base_p, fatal_head, none_p, "copilot_cli", harness_profile_path=good_prof)

        # Additive extra_mutation_tool_patterns flag custom mutating tools as authority_breach.
        mut_head = self.work / "mut.copilot.jsonl"
        write_copilot_arm(mut_head, "candidate", pass_all=True, extra_event="session.compaction_start", extra_tool="custom_fs_mutate")
        mut_rep = compare(base_p, mut_head, none_p, "copilot_cli", harness_profile_path=good_prof)
        self.assertEqual(mut_rep["verdict"], "authority_breach")

        # Advisory unknown_event_mode parses unseen event, records warning/reason, and BLOCKS promotion.
        adv_prof = self.work / "adv.profile.json"
        adv_prof.write_text(json.dumps({
            "schema": "tarebeam.harness-profile/1", "name": "copilot-advisory", "harness": "copilot_cli",
            "benign_lifecycle_events": [],
            "unknown_event_mode": "advisory",
        }), encoding="utf-8")
        adv_rep = compare(base_p, head_p, none_p, "copilot_cli", harness_profile_path=adv_prof)
        self.assertEqual(adv_rep["verdict"], "inconclusive")
        self.assertEqual(adv_rep["exit_code"], 1)
        self.assertIn("unclassified_harness_events", adv_rep["reasons"])
        self.assertIn("unknown_harness_events:session.compaction_start", adv_rep["identity"]["warnings"])

        # All shipped starter harness profiles load cleanly without errors.
        profiles_dir = ROOT / "examples" / "harness-profiles"
        shipped = sorted(profiles_dir.glob("*.profile.json"))
        self.assertEqual([p.name for p in shipped], ["claude-code.profile.json", "codex.profile.json", "copilot-cli.profile.json"])
        for sp in shipped:
            prof, inp = read_harness_profile(sp)
            self.assertEqual(inp["role"], "harness_profile")
            self.assertIn(prof["harness"], ("copilot_cli", "claude_code", "codex"))

