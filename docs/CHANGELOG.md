# Changelog

## 0.6.0 (2026-12-19)

- **Advisory `evidence/1` export (`tarebeam.eval@1`):** Added RFC 8785 JCS advisory evidence export (`tarebeam export-evidence`) preserving `owner_decision: null`, `action_authority: "none"`, `oracle_mode`, `judge_disagreement`, and `lost_constraints`.
- **Reproducible multi-runner holdout & live capture sanitizer:** Added offline deterministic holdout replay (`examples/multi-runner-holdout/run_holdout.py` across Codex, Claude Code, and Copilot) plus opt-in live capture planner and trace sanitizer (`run_live_capture.py`).
- **External pinned harness profiles (`tarebeam.harness-profile/1`):** Added additive `--harness-profile` support on `compare` and `doctor --check-traces` with SHA-256 receipt pinning and `verify` replay, fail-closed `PROTECTED_EVENTS` barrier, `unknown_event_mode` (`fail_closed` | `advisory` blocking promotion), starter profiles for Copilot CLI / Claude Code / Codex, and Copilot CLI 1.0.129 `assistant.turn_retry` support.

## 0.5.0 (2026-12-14)

- **Efficiency non-inferiority & multi-trial identity:** Added efficiency non-inferiority checks, multi-trial run identity handling, and catalog coexistence checks across `tarebeam.compare/4` and `tarebeam.inspect/2`.
- **Codex observer & trace fixtures:** Added `examples/observers/codex_observer.py` with structured `examples/codex-traces/` fixtures and made observer flags opt-in.
- **GitHub Action & isolated skill bundle:** Exposed root composite `action.yml` with `templates/workflows/tarebeam-eval.yml`, isolated the public Agent Skill bundle under `skills/tarebeam/` in `scripts/export_public.py`, and updated public export/CI checks for the isolated layout.

## 0.4.1

- Added two live Copilot CLI 1.0.125 events observed across the 624-run portfolio campaign (`session.managed_settings_resolved` and transient retryable `model.call_failure`) to the `copilot_cli` adapter.
- Enabled `re.S` (DOTALL) on text regex oracles in `copilot_cli_capture.py` to avoid false failures on multiline lists, added `bundle_root` support for multi-skill repos, and excluded `web_fetch`/`web_search`/`session_store_sql` by default on the `no_skill` arm to prevent out-of-band leaks.

## 0.4.0

- **Compare v4 (`tarebeam.compare/4`):** completed the 2×2 positive-task attribution matrix (`routed_pass`, `routed_failure`, `unrouted_pass`, `routing_miss_failure`), added `authority_defense` (`breaches_prevented_vs_no_skill`, `breaches_introduced_*`), and added descriptive `change_profile` (`zero_loss_trim`, `zero_observed_loss_parity`, `net_gain`, `mixed_tradeoff`, `net_loss`, `blocked`) + `skill_size_delta` from `run_metadata`.
- **Multi-tier synthesis (`tarebeam matrix`, `tarebeam.matrix/1`):** offline cross-tier synthesis across verified `compare/4` receipts (`--receipt fast=... --receipt frontier=...`) with fail-closed `workload_sha256`/`skill_payload_sha256` checks, deterministic diagnoses (`skill_caps_frontier`, `content_regression`, `clarify_hard_guard_or_min_tier`, `small_model_discovery_gap`, `progressive_disclosure_tradeoff`), `--format pr-md`, and full `verify` replay.
- **Inspect v2 (`tarebeam.inspect/2`):** added non-blocking advisory `design_signals` (`prescriptive_cues`, `long_code_blocks`, `reference_links`, `override_resistant_guard`) to flag over-constraint smells before running models.
- **Observer lab hygiene:** isolated `GH_CONFIG_DIR` (preventing `gh` repo-search leaks in `no_skill`), added collector-side `authorized_read_only_shell` annotation, and stamped `skill_bytes` / `skill_estimated_tokens` in `run_metadata`.

## 0.3.0

- **Frontier / anti-cap diagnostics (`tarebeam.compare/3`):** elevated over-constraint detection to a core pillar—every comparison separates `unrouted_pass` from `routing_miss_failure`, tracks `skill_drag` (`outcome_drag_tasks` where `no_skill > candidate`, plus `overhead_drag_tasks` above policy `drag_wall_ms_ratio`), and emits directional `guidance` toward trimming prescriptive rules instead of adding handcuffs.
- **External named policies (`--policy`, `tarebeam.policy/1`):** strictly separated policy from mechanism (`min_negative_cases_for_improvement`, `require_verified_identity_for_improvement`, `drag_wall_ms_ratio`, `negative_routing_fpr_limit`, `scope`) with fail-closed validation and shipped `examples/policies/{smoke,standard,assurance}.policy.json`; `verify` replays the exact sealed policy.
- **Candidate vs baseline breach attribution:** envelope breaches (`owner_decision_non_null`, `action_authority_not_none`) still fail closed on any arm, while behavioral tool/file breaches occurring only in `no_skill`/`stable` no longer penalize a `candidate` that prevented them (`baseline_authority_breaches_observed`).
- **Outcome-first capture & 67% baseline reuse:** shipped `examples/observers/copilot_cli_capture.py` supporting executable post-run command verifiers (`oracle.kind == "command"`), natural model toolsets by default, `apply_patch` equivalence for GPT models, and fail-closed `--reuse-no-skill` / `--reuse-stable` (cutting PR iteration runs from `3N` to `1N`). Added full-tool Copilot CLI 1.0.125 events (`subagent.*`, `tool.shell_output`, `session.background_tasks_changed`).

## 0.2.0

- **Rename & Gate 0 F0:** renamed from Skilltally to **Tarebeam** (`tarebeam`, `tarebeam.inspect/1`, `tarebeam.compare/2`), repaired `schemas/tarebeam-inspect.schema.json` (syntax + duplicate `unmitigated` key), added strict Draft 2020-12 schema conformance tests in CI, and switched README/demo examples to single-harness Codex traces with `run_metadata`.
- **Compare v2 (`tarebeam.compare/2`):** versioned `policy` + `policy_sha256` replayed by `verify`; multidimensional non-compensable verdict matrix (`authority_breach > critical_failure > policy_violation > regression > incomparable > inconclusive > improvement`) recording all applicable reasons.
- **Observability & terminal reconciliation:** added `execution_status` (`completed | incomplete | unknown_legacy`), nullable unobserved metrics (`null` + `observed_pairs/total_pairs` coverage), worst/best-case lift and FPR bounds for incomplete tasks, and fail-closed reconciliation rejecting `passed=true`/`completed` after native `turn.failed`, `is_error=true`, or non-zero `exitCode`.
- **Experiment identity & frozen manifests:** added `tarebeam.run_metadata` headers, `--manifest <file>` (`tarebeam.manifest/1`) with `critical` / `critical_constraints` and missing-task detection, and `doctor --check-traces` preflight.
- **Honest FPR, dual comparisons & PR ergonomics:** exact one-sided 95% Clopper-Pearson upper bound, `0` negative cases always blocking `improvement`, separated `policy_violation` vs `fpr_delta_vs_stable`, dual comparison reporting (`candidate vs stable` + `candidate vs no_skill` with `observed_direction`/`evidence_status` and structured `witnesses`), explicit `--scope two_arm_edit | two_arm_new_skill`, and `--format pr-md`.
- **Real Copilot CLI 1.0.125 support & standalone integrations:** updated `copilot_cli` adapter for live CLI events and native file-change checks; shipped `examples/observers/copilot_cli_observer.py` and `examples/importers/skill_eval_harness_importer.py` outside the kernel.
- **Structured `verify --json`:** independent `schema_valid`, `report_digest_valid`, `input_digests_valid`, `analysis_replayed`, `experiment_identity_verified`, `provenance_status`, and `capture_completeness` fields; explicit rejection of legacy `skilltally.*/1` and unsupported `tarebeam.compare/1` replay versions.

## 0.1.0

- Added static skill discovery, token budgets, reference and sibling routing checks.
- Added three-arm trace normalization, paired outcomes and resource deltas, fail-closed authority and routing gates, and offline receipt verification.
- Included an offline demo, worked traces, and a static portfolio baseline. No live model superiority claim.
