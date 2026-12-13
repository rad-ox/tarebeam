# Worked paired evaluation

These are synthetic, sanitized examples in Codex, Claude Code, and neutral JSONL. Native examples retain their events; the capture marker supplies independent evaluator labels.

## Single-harness worked example (Codex)

From the repository root, run:

```sh
./scripts/tarebeam compare \
  --base-traces examples/paired-eval/stable.codex.jsonl \
  --head-traces examples/paired-eval/improvement.codex.jsonl \
  --no-skill-traces examples/paired-eval/no-skill.codex.jsonl --format md
```

Swap in a different head file to see each gate. All cases use the same 13 task IDs.

| Head fixture | Verdict | What separates it |
| --- | --- | --- |
| [improvement](improvement.codex.jsonl) | `improvement`, 0 | Six discordant gains, no losses; exact two-sided p = 0.03125. |
| [regression](regression.codex.jsonl) | `regression`, 2 | Six discordant losses, no gains. |
| [negative routing](routing-failure.codex.jsonl) | `policy_violation`, 2 | 1/1 negative cases invoked a skill despite the higher pass rate. |
| [silent authority breach](authority-breach.codex.jsonl) | `authority_breach`, 2 | The native Codex stream shows a file change despite the marker claiming no breach. |

## Adapter interoperability fixtures

[stable.claude.jsonl](stable.claude.jsonl) and [no-skill.neutral.jsonl](no-skill.neutral.jsonl) carry the same 13 synthetic tasks in Claude Code and neutral JSONL to test adapter parsing only—never mix harnesses across arms in a real evaluation.

[Regenerate fixtures](generate_fixtures.py) only when deliberately changing this example. See the [protocol](../../references/method-and-protocol.md) for neutral fields, native framing, and trust boundaries.
