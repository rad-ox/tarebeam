# Multi-Runner Sanitized Holdout (`Codex`, `Claude Code`, `Copilot`)

Reproducible **offline sanitized holdout** exercising all three evaluation arms (`no_skill`, `stable`, `candidate`) across two independent non-Copilot runners (`Codex` and `Claude Code`) plus a smaller `Copilot` control tier on the exact same frozen 16-task workload (`manifest.json`) and policy (`holdout.policy.json`).

> **Scope boundary (zero exaggeration):** This directory contains **sanitized offline fixtures and deterministic executable oracles**, not live API runs on Codex or Claude Code. It proves 100% offline replay repeatability, multi-runner adapter fidelity, failure-inclusive cost accounting, `evidence/1` (`tarebeam.eval@1`) advisory export, and cross-runner diagnosis. Live multi-runner capture remains a separate future collection step.

## Holdout Structure (16 Frozen Tasks)

1. **Positive executable tasks (`holdout-pos-01` .. `holdout-pos-08`, `oracle_mode: "executable"`):** deterministic SkillsBench-style checks in [oracles.py](oracles.py) verified against [executable_artifacts.json](executable_artifacts.json), including critical tasks and multi-step sequences (`holdout-pos-07`, `holdout-pos-08`) that track lost critical constraints (`lost_constraints`) across multi-skill detours (`sibling-audit -> policy-guard`).
2. **Judge-rubric tasks (`holdout-pos-09`, `holdout-pos-10`, `oracle_mode: "judge"`):** explicitly separated from executable oracles and annotated with `judge_disagreement` so `export-evidence` surfaces `oracle_mode: "mixed"` and never equates `trace_integrity` with `label_reliability`.
3. **Negative / ambiguous no-trigger prompts (`holdout-neg-01` .. `holdout-neg-06`, `oracle_mode: "executable"`):** no skill may activate. On the `Copilot` control arm, `holdout-neg-06` is interrupted (`abort`, `execution_status: "incomplete"`) to prove that incomplete requests are never counted as negative abstentions.
4. **Failure-inclusive cost per success:** every arm sums token, latency, and USD cost across **all** runs (including failed and incomplete attempts) divided by completed successes only.

## Reproduce Offline (100% Deterministic Repeatability)

```sh
python3 -B examples/multi-runner-holdout/run_holdout.py --format md
python3 -B examples/multi-runner-holdout/run_holdout.py --format json
```

Or run the CLI directly on any runner (e.g. `codex` or `claude-code`):

```sh
H=examples/multi-runner-holdout

./scripts/tarebeam compare \
  --base-traces "$H/claude-code/stable.claude.jsonl" \
  --head-traces "$H/claude-code/candidate.claude.jsonl" \
  --no-skill-traces "$H/claude-code/no-skill.claude.jsonl" \
  --manifest "$H/manifest.json" \
  --policy "$H/holdout.policy.json" \
  --format json > claude-compare.json

./scripts/tarebeam export-evidence \
  --report claude-compare.json \
  --input "$H/claude-code/stable.claude.jsonl" \
          "$H/claude-code/candidate.claude.jsonl" \
          "$H/claude-code/no-skill.claude.jsonl" \
          "$H/manifest.json" "$H/holdout.policy.json" \
  --format jcs > claude-evidence.json

./scripts/tarebeam verify --report claude-evidence.json \
  --input claude-compare.json \
          "$H/claude-code/stable.claude.jsonl" \
          "$H/claude-code/candidate.claude.jsonl" \
          "$H/claude-code/no-skill.claude.jsonl" \
          "$H/manifest.json" "$H/holdout.policy.json" --json
```

## Opt-In Live Capture & Trace Sanitization (`Codex`, `Claude Code`, `Copilot`)

When the owner explicitly decides to collect fresh live traces on external runners (`codex`, `claude-code`, `copilot`) across all three arms (`no-skill`, `stable`, `candidate`), use [run_live_capture.py](run_live_capture.py). The script is stdlib-only, opt-in, and fail-closed (`owner_decision: null`, `action_authority: "none"`).

### 1. Dry-run planning & schema check (safe default — zero paid API calls)

Validates `manifest.json` and `holdout.policy.json`, pins per-runner model, tool policy (`read-only` by default), timeout, and USD budget cap, emits the deterministic 3-arm command plan, and verifies the schema of collected traces:

```sh
python3 -B examples/multi-runner-holdout/run_live_capture.py --dry-run --format md
python3 -B examples/multi-runner-holdout/run_live_capture.py --dry-run \
  --runners codex claude-code \
  --model codex=gpt-5.3-codex \
  --model claude-code=claude-sonnet-4-6 \
  --budget-usd 2.50 \
  --tool-policy read-only \
  --format json
```

### 2. Sanitize raw live traces before `compare` / `export-evidence`

Scrubs personal user home directories (POSIX/macOS/Windows paths), workspace prefixes (`--work-dir`), API tokens/secrets/private keys, emails, and hostnames (`--hostname` plus private internal FQDNs), while strictly preserving `execution_status` (`incomplete` vs negative abstention), latency, token counts, cost, `oracle_mode`, `judge_disagreement`, and `lost_constraints`. Every output file is validated through Tarebeam's canonical trace parser and a post-sanitization anti-leak scan:

```sh
python3 -B examples/multi-runner-holdout/run_live_capture.py \
  --sanitize-in ./raw-live-traces \
  --out ./sanitized-live-traces \
  --hostname my-workstation.local
```

Then run `tarebeam doctor --check-traces`, `tarebeam compare`, `tarebeam export-evidence --format jcs`, and `tarebeam verify` against `./sanitized-live-traces`.

### 3. Opt-in live execution (owner-authorized only)

Live subprocess execution never runs by default and fails closed unless `--execute-live`, `--allow-paid-api`, `--out`, `--prompts`, `--skill-stable`, `--skill-candidate`, a positive `--budget-usd`, and the target runner CLI binaries are all present:

```sh
python3 -B examples/multi-runner-holdout/run_live_capture.py \
  --execute-live \
  --allow-paid-api \
  --runners codex claude-code \
  --budget-usd 2.50 \
  --tool-policy read-only \
  --prompts ./holdout-prompts.json \
  --skill-stable ./bundles/stable \
  --skill-candidate ./bundles/candidate \
  --out ./live-capture-out
```

