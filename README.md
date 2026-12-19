<p align="center">
  <img src="assets/banner.svg" alt="Tarebeam — Paired Offline Evaluation for Agent Skills" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/tarebeam/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/tarebeam/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rad-ox/tarebeam/releases/latest"><img src="https://img.shields.io/github/v/release/rad-ox/tarebeam?include_prereleases&label=preview&color=59E1BE" alt="Latest Preview Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-59E1BE" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/authority-read--only-F59E0B" alt="Read-only" />
</p>

> **Did the Agent Skill edit help — or is it slowing down your best models?**  
> **Tarebeam** compares paired offline traces with, without, and after a skill edit so you can catch regressions, missed triggers, unauthorized tool actions, and over-constraining rules before merging.  
> *Not a model runner or prompt optimizer — Tarebeam evaluates skill packages offline and leaves every change decision to you.*

<p align="center">
  <a href="#30-second-demo--install">30-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#local-verification">Verification</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#explore-the-rad-ox-assurance-suite">Suite</a>
</p>

---

## 30-Second Demo &amp; Install

Install the self-contained Agent Skill + Python 3.11+ stdlib CLI in one command:

```sh
npx skills add rad-ox/tarebeam
```

Or run offline directly from a clone (zero install required):

```sh
python3 -B scripts/tarebeam_demo.py
./install.sh --dest ./installed-tarebeam
./installed-tarebeam/scripts/tarebeam inspect ./installed-tarebeam
```

Use `./scripts/tarebeam` directly, `make install` to link the CLI and skill locally, or `install.sh --dest` to copy a standalone bundle.

---

## Caught in the Act

| What looks good at first | What Tarebeam checks |
|---|---|
| Candidate beats stable (`+10 pp`) | Shows both `candidate vs stable` and `candidate vs no-skill` with exact lost tasks and `skill_drag` cues when a skill slows down frontier models. |
| Model skipped the skill tool | Separates genuine routing misses from tasks the model solved directly, and aggregates fast vs. frontier models via `tarebeam matrix`. |
| Candidate passes with zero false triggers | Requires negative cases before claiming improvement and reports exact 95% Clopper-Pearson upper bounds (`0/20 → ≤13.91%`). |
| Every task passed (or timed out) | Unauthorized file edits, critical failures, and timeout/error mismatches block the run before any pass-rate gain is counted. |
| PR receipt opens as valid JSON | `verify --json` replays the sealed policy against the original traces and checks schema, digests, and completeness independently. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="Tarebeam 4-Stage Paired Skill Evidence Pipeline" width="100%" />
</p>

1. **Inspect:** Check `SKILL.md` size, broken references, sibling overlaps, and over-constraint signals before running any model.
2. **Align &amp; Compare:** Weigh `no-skill`, `stable`, and `candidate` traces on the exact same task set under an external policy file.
3. **Verify offline:** Let any reviewer replay the JSON receipt and inputs deterministically (`action_authority: "none"`).

---

## Quick Start

```sh
P=examples/paired-eval

./scripts/tarebeam inspect . --format md

./scripts/tarebeam doctor --check-traces \
  "$P/stable.codex.jsonl" \
  "$P/improvement.codex.jsonl" \
  "$P/no-skill.codex.jsonl" --json

./scripts/tarebeam compare \
  --base-traces "$P/stable.codex.jsonl" \
  --head-traces "$P/improvement.codex.jsonl" \
  --no-skill-traces "$P/no-skill.codex.jsonl" \
  --format pr-md

./scripts/tarebeam compare \
  --base-traces "$P/stable.codex.jsonl" \
  --head-traces "$P/improvement.codex.jsonl" \
  --no-skill-traces "$P/no-skill.codex.jsonl" \
  --format json > comparison.json

./scripts/tarebeam verify --report comparison.json \
  --input "$P/stable.codex.jsonl" \
          "$P/improvement.codex.jsonl" \
          "$P/no-skill.codex.jsonl" --json
```

<details>
<summary>Policies, capture helpers &amp; reference docs</summary>

- **Named policies:** External JSON files live in [`examples/policies/`](examples/policies/smoke.policy.json) (`--policy`, zero hidden thresholds in code; supports optional `max_quality_drop_pp`, `min_cost_savings_ratio`, and `coexistence_scope`).
- **Advisory `evidence/1` export (`tarebeam.eval@1`):** Run `./scripts/tarebeam export-evidence --report comparison.json --input <original-files> --format jcs` to emit a deterministic RFC 8785 JCS advisory envelope (`owner_decision: null`, `action_authority: "none"`, `advisory: true`) for Assertide that separates `trace_integrity` from `label_reliability` (`oracle_mode`, `judge_disagreements`) and bounds claims per runner and model ([schema](schemas/tarebeam-evidence.schema.json)).
- **Capture &amp; import helpers:** [`copilot_cli_capture.py`](examples/observers/copilot_cli_capture.py) (reuses verified `no-skill`/`stable` baselines to cut PR capture runs by 67% + executable command oracles), [`copilot_cli_observer.py`](examples/observers/copilot_cli_observer.py), [`codex_observer.py`](examples/observers/codex_observer.py) (read-only sandbox by default, explicit opt-in auth/write flags + [sanitized Codex traces](examples/codex-traces/README.md)), and [`skill_eval_harness_importer.py`](examples/importers/skill_eval_harness_importer.py) (multi-trial aware).
- **Guides &amp; holdout:** [Worked fixtures](examples/paired-eval/README.md) · [Multi-runner sanitized holdout (`Codex`, `Claude Code`, `Copilot`)](examples/multi-runner-holdout/README.md) · [Method &amp; protocol](references/method-and-protocol.md) · [11-skill portfolio baseline](docs/portfolio-baseline-report.md).

</details>

---

## Add to GitHub Actions (5 Lines)

Zero external dependencies — runs `inspect` on PRs touching `SKILL.md` (or `command: compare` on paired JSONL traces) and writes the receipt to `$GITHUB_STEP_SUMMARY` ([workflow template](templates/workflows/tarebeam-skill-check.yml)):

```yaml
- uses: rad-ox/tarebeam@v0.6.0   # pin to a release tag or commit SHA
  with:
    command: inspect   # or "compare" with base/head/no-skill traces
    paths: skills
    mode: shadow       # switch to "gate" to fail on findings
```

---

## Local Verification &amp; Limits

```sh
make ci
```

Runs secret checks, SVG and skill validation, the 30-second demo, offline installer checks, the MIT export audit, and the full test suite.

**Evidence boundaries &amp; preview limits (`v0.6.0`):**

- **Static inspection (`tarebeam inspect`):** checks `SKILL.md` size, links, anti-triggers, lexical overlap, and optional `agents/openai.yaml` declarations offline — never proves live routing or runtime enforcement.
- **Sanitized offline fixture &amp; holdout replay:** [`examples/multi-runner-holdout/`](examples/multi-runner-holdout/README.md) replays deterministic sanitized traces across `Codex`, `Claude Code`, and `Copilot` (`126` executable oracle checks, negative no-trigger prompts, interrupted-vs-abstention checks, failure-inclusive cost/success, and 100% 2× replay repeatability). Fixture replay validates adapter fidelity and offline determinism only — **not** live model performance on Codex or Claude Code.
- **Live runner capture:** historical live runs are bounded strictly to 624 isolated `copilot_cli` runs across two models (`claude-haiku-4.5` and `gpt-6.3-astra`) on an internal skill suite; they do not generalize to untested runners, models, or full-catalog live deployments. Live `codex` / `claude_code` capture and independent third-party PR pilots remain future work.
- **Authority &amp; oracle boundary:** Tarebeam trusts independently collected oracle labels (`trace_integrity` never establishes `label_reliability`) and never executes models, signs receipts, or authorizes action (`owner_decision: null`, `action_authority: "none"`).

---

## Explore the `rad-ox` Assurance Suite

### Which `rad-ox` tool fits your question?

| Tool | Question it answers | Primary artifact |
| --- | --- | --- |
| **[DRIFT](https://github.com/rad-ox/drift)** | Does this change satisfy a formal, owner-approved behavior contract? | `.drift/contracts/*.toml` proof gate |
| **[Countergreen](https://github.com/rad-ox/countergreen)** | Would a plausible wrong implementation slip past our green tests? | Green-PR test adequacy &amp; mutant triage |
| **[Assertide](https://github.com/rad-ox/assertide)** | Is this completion, fix, or statistical claim backed by verified receipts? | `evidence/1` claim admissibility verdict |
| **[Keelpin](https://github.com/rad-ox/keelpin)** | Did a green dependency bump change consumer behavior, or can a workaround be deleted? | `behavior.lock.json` compatibility report |
| **[Riskweir](https://github.com/rad-ox/riskweir)** | Does an anytime-valid sequential e-process support promoting this stochastic/LLM change? | Hash-chained e-process ledger &amp; receipt |
| **Tarebeam** *(you are here)* | Did this Agent Skill edit help, hurt routing/authority, or add skill drag across models? | Paired 3-arm trace receipt &amp; advisory `evidence/1` |
| **[Intentweld](https://github.com/rad-ox/intentweld)** | Does this ticket or spec hide a decision that changes what gets built? | Sandboxed disambiguation witness (one question or none) |

Each tool works standalone with zero cross-dependencies:

<table>
  <tr>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/drift"><img src="https://raw.githubusercontent.com/rad-ox/drift/main/assets/icon.svg" width="36" height="36" alt="DRIFT" /><br /><strong>DRIFT</strong></a><br /><sub>Contract gate</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/countergreen"><img src="https://raw.githubusercontent.com/rad-ox/countergreen/main/assets/icon.svg" width="36" height="36" alt="Countergreen" /><br /><strong>Countergreen</strong></a><br /><sub>Green-PR review</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/assertide"><img src="https://raw.githubusercontent.com/rad-ox/assertide/main/assets/icon.svg" width="36" height="36" alt="Assertide" /><br /><strong>Assertide</strong></a><br /><sub>Claim checks</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/keelpin"><img src="https://raw.githubusercontent.com/rad-ox/keelpin/main/assets/icon.svg" width="36" height="36" alt="Keelpin" /><br /><strong>Keelpin</strong></a><br /><sub>Upgrade locks</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/riskweir"><img src="https://raw.githubusercontent.com/rad-ox/riskweir/main/assets/icon.svg" width="36" height="36" alt="Riskweir" /><br /><strong>Riskweir</strong></a><br /><sub>Stat eval gate</sub></td>
    <td align="center" valign="top" width="14.2%"><img src="assets/icon.svg" width="36" height="36" alt="Tarebeam" /><br /><strong>Tarebeam</strong><br /><sub><em>You are here</em></sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/intentweld"><img src="https://raw.githubusercontent.com/rad-ox/intentweld/main/assets/icon.svg" width="36" height="36" alt="Intentweld" /><br /><strong>Intentweld</strong></a><br /><sub>Disambiguation</sub></td>
  </tr>
</table>

[MIT License](LICENSE) · [Changelog](docs/CHANGELOG.md) · [Contributing](.github/CONTRIBUTING.md) · [Security](.github/SECURITY.md)
