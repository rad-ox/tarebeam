# Sanitized Codex Observed Traces

Three paired, sanitized OpenAI Codex (`codex exec --json`) trace files formatted to the contract of [`examples/observers/codex_observer.py`](../observers/codex_observer.py):

- [no-skill.codex.jsonl](no-skill.codex.jsonl) (`no_skill` arm)
- [stable.codex.jsonl](stable.codex.jsonl) (`stable` arm, `v1.0.0`, includes a `sibling-audit -> policy-guard` multi-skill detour on `codex-pos-05`)
- [candidate.codex.jsonl](candidate.codex.jsonl) (`candidate` arm, `v1.1.0`, trimmed payload with `+6/-0` gains and `0/4` negative false triggers)

All workspace paths are sanitized to `<work>`, no credentials or private payloads are present, and `input_tokens`/`output_tokens` are reconciled directly from native `turn.completed.usage` events.

## Preflight, Compare, and Verify

```sh
C=examples/codex-traces

./scripts/tarebeam doctor --check-traces \
  "$C/no-skill.codex.jsonl" \
  "$C/stable.codex.jsonl" \
  "$C/candidate.codex.jsonl" --json

./scripts/tarebeam compare \
  --base-traces "$C/stable.codex.jsonl" \
  --head-traces "$C/candidate.codex.jsonl" \
  --no-skill-traces "$C/no-skill.codex.jsonl" \
  --policy examples/policies/smoke.policy.json \
  --format pr-md
```
