![Tarebeam Observatory Deck banner](assets/banner.svg)

**CI:** Python 3.14 · **Version:** 0.4.1 · **License:** [MIT](LICENSE) · **Runtime:** stdlib only · `action_authority: none`

**Did the Agent Skill edit help—or is the skill capping a frontier model?**
Tarebeam weighs paired offline traces (`no-skill`, `stable`, `candidate`), catches critical losses, negative routing, native authority breaches, and over-constraint `skill_drag`, and lets a second reviewer replay the PR receipt offline. Skip it for prompt rewrites, dependency locks, or release approval.

## Golden path · 30 seconds

```sh
python3 -B scripts/tarebeam_demo.py
./install.sh --dest ./installed-tarebeam
./installed-tarebeam/scripts/tarebeam inspect ./installed-tarebeam
```

No installation is needed for `./scripts/tarebeam`. Use `make install` to link the CLI and skill into the local bin, Copilot, and Agent Skills directories. Alternatively, `install.sh --dest` copies an offline bundle without activating it in any host.

## Caught in the act

| What looks good at first | What Tarebeam checks |
| --- | --- |
| Candidate beats stable (+10 pp) | Both `candidate vs stable` and `candidate vs no-skill` appear side-by-side with exact lost task IDs and `skill_drag` cues to trim over-constraining rules. |
| Model skipped the skill tool (`unrouted`) | Full 2×2 attribution (`routed_pass`, `routed_failure`, `unrouted_pass`, `routing_miss_failure`) plus `tarebeam matrix` across fast vs frontier models. |
| Candidate passes 0/20 negative cases | Zero negatives blocks `improvement`; non-empty negatives report the exact 95% Clopper-Pearson upper bound (`0/20 → ≤13.91%`). |
| Candidate passes every task (or times out silently) | Native tool mutations, critical manifest failures, and `turn.failed`/timeout discrepancies block the run before any pass-rate gain. |
| Receipt still opens as JSON | `verify --json` replays the sealed policy and reports schema, digest, input, replay, identity, and completeness separately. |

![Four-stage evidence workflow](assets/workflow.svg)

## Inspect, compare, verify

```sh
./scripts/tarebeam inspect ./SKILL.md --format md
./scripts/tarebeam doctor --check-traces \
  examples/paired-eval/stable.codex.jsonl \
  examples/paired-eval/improvement.codex.jsonl \
  examples/paired-eval/no-skill.codex.jsonl --json
./scripts/tarebeam compare --base-traces examples/paired-eval/stable.codex.jsonl \
  --head-traces examples/paired-eval/improvement.codex.jsonl \
  --no-skill-traces examples/paired-eval/no-skill.codex.jsonl \
  --format pr-md
./scripts/tarebeam compare --base-traces examples/paired-eval/stable.codex.jsonl \
  --head-traces examples/paired-eval/improvement.codex.jsonl \
  --no-skill-traces examples/paired-eval/no-skill.codex.jsonl \
  --format json > comparison.json
./scripts/tarebeam verify --report comparison.json --input \
  examples/paired-eval/stable.codex.jsonl examples/paired-eval/improvement.codex.jsonl \
  examples/paired-eval/no-skill.codex.jsonl --json
```

All three traces in the example use the same Codex format and pinned `run_metadata`; mixed harnesses trigger `incomparable`. Named evaluation policies live outside code in [examples/policies/](examples/policies/smoke.policy.json) (`--policy`, schema `tarebeam.policy/1`). Standalone helpers live outside the kernel in [copilot_cli_capture.py](examples/observers/copilot_cli_capture.py) (fail-closed `--reuse-no-skill` / `--reuse-stable` cutting PR iterations by 67% + outcome-first command verifiers), [copilot_cli_observer.py](examples/observers/copilot_cli_observer.py), and [skill_eval_harness_importer.py](examples/importers/skill_eval_harness_importer.py). See the [worked fixtures](examples/paired-eval/README.md), [method and protocol](references/method-and-protocol.md), and the [11-skill static portfolio baseline](docs/portfolio-baseline-report.md).

## Limits

`v0.4.1` is an **initial public preview**: the `copilot_cli` adapter has been exercised on 624 isolated live runs (`claude-haiku-4.5` and `gpt-6.3-astra`), while the `claude_code` and `codex` adapters are currently validated on structured fixtures only; independent external PR replay and third-party team pilots remain open. Inspect uses approximate tokens and lexical overlap, not model routing. Compare trusts independently collected oracle labels and tool evidence; it does not run models, sign receipts, prove capture completeness, or authorize action. The fixture results are not field evidence. There is no `.drift/` requirement and local analysis makes no network calls.

[Changelog](docs/CHANGELOG.md) · [Contributing](.github/CONTRIBUTING.md) · [Security](.github/SECURITY.md)
