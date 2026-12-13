<p align="center">
  <img src="assets/banner.svg" alt="TAREBEAM — Paired Offline Evaluation for Agent Skills" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/tarebeam/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/tarebeam/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rad-ox/tarebeam/releases/latest"><img src="https://img.shields.io/github/v/release/rad-ox/tarebeam?include_prereleases&label=preview&color=59E1BE" alt="Latest Preview Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-59E1BE" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/action__authority-none-F59E0B" alt="action_authority: none" />
</p>

> **Did the Agent Skill edit help — or is the skill capping a frontier model?**  
> **TAREBEAM** weighs paired offline traces (`no-skill`, `stable`, `candidate`), catches critical losses, false routing, native authority breaches, and over-constraint `skill_drag`, and lets a second reviewer replay the PR receipt offline (`action_authority: "none"`).  
> **Skip it** for prompt rewrites, dependency locks, or release approval — Tarebeam evaluates skill packages and never runs models or authorizes changes.

<p align="center">
  <a href="#30-second-demo">30-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#local-verification">Verification</a> ·
  <a href="#limits">Limits</a>
</p>

---

## 30-Second Demo

Run offline with Python 3.11+ standard library only — zero install required:

```sh
python3 -B scripts/tarebeam_demo.py
./install.sh --dest ./installed-tarebeam
./installed-tarebeam/scripts/tarebeam inspect ./installed-tarebeam
```

No installation is needed for `./scripts/tarebeam`. Use `make install` to link the CLI and skill into your local bin, Copilot, and Agent Skills directories, or `install.sh --dest` to copy an isolated offline bundle.

---

## Caught in the Act

| What looks good at first | What Tarebeam checks |
|---|---|
| Candidate beats stable (`+10 pp`) | Shows `candidate vs stable` and `candidate vs no-skill` side-by-side with exact lost task IDs and `skill_drag` cues to trim over-constraining rules. |
| Model skipped the skill (`unrouted`) | Full 2×2 attribution (`routed_pass`, `routed_failure`, `unrouted_pass`, `routing_miss_failure`) plus `tarebeam matrix` across fast vs. frontier models. |
| Candidate passes `0/20` negative cases | Zero negatives blocks `improvement`; non-empty negatives report the exact 95% Clopper-Pearson upper bound (`0/20 → ≤13.91%`). |
| Candidate passes every task (or times out) | Native tool mutations, critical manifest failures, and `turn.failed`/timeout discrepancies block the run before any pass-rate gain. |
| Receipt still opens as JSON | `verify --json` replays the sealed policy and reports schema, digest, input, replay, identity, and completeness separately. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="TAREBEAM 4-Stage Paired Skill Evidence Pipeline" width="100%" />
</p>

---

## Quick Start

```sh
P=examples/paired-eval

./scripts/tarebeam inspect ./SKILL.md --format md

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

All three traces in the example share the Codex format and pinned `run_metadata`; mixed harnesses return `incomparable`. Named evaluation policies live outside code in [examples/policies/](examples/policies/smoke.policy.json) (`--policy`, schema `tarebeam.policy/1`). Standalone helpers live outside the kernel in [copilot_cli_capture.py](examples/observers/copilot_cli_capture.py) (fail-closed `--reuse-no-skill` / `--reuse-stable` cutting PR iterations by 67% + executable command oracles), [copilot_cli_observer.py](examples/observers/copilot_cli_observer.py), and [skill_eval_harness_importer.py](examples/importers/skill_eval_harness_importer.py). See the [worked fixtures](examples/paired-eval/README.md), [method and protocol](references/method-and-protocol.md), and the [11-skill static portfolio baseline](docs/portfolio-baseline-report.md).

---

## Local Verification

```sh
make ci
```

Runs secret checks, SVG validation, skill checks, the 30-second demo, offline installer checks, the MIT export audit, and the full `evals/` suite.

---

## Limits

`v0.4.1` is an **initial public preview**: the `copilot_cli` adapter has been exercised on 624 isolated live runs (`claude-haiku-4.5` and `gpt-6.3-astra`), while the `claude_code` and `codex` adapters are currently validated on structured fixtures only; independent external PR replay and third-party team pilots remain open. Inspect uses approximate tokens and lexical overlap, not model routing. Compare trusts independently collected oracle labels and tool evidence; it does not run models, sign receipts, prove capture completeness, or authorize action. Fixture results are not field evidence. There is no `.drift/` requirement and local analysis makes no network calls.

[MIT License](LICENSE) · [Changelog](docs/CHANGELOG.md) · [Contributing](.github/CONTRIBUTING.md) · [Security](.github/SECURITY.md)
