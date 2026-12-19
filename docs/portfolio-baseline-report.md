# rad-ox portfolio baseline · 2026-12-13

Static metadata and routing inspection of this local checkout with Tarebeam `0.4.1`, Python 3.14.10. This is **not** a live routing study, paired multi-model benchmark, or release decision. No model or network was used. `owner_decision: null`; `action_authority: "none"`.

## Reproduce

Run from the Tarebeam root in the portfolio workspace (Bash). Canonical files are explicit so a copied skill under a product's packaging tree is not mistaken for another sibling.

```bash
./scripts/tarebeam inspect \
  ../drift/drift/agent/skills/{drift,drift-review,drift-fleet,drift-recall,drift-pro,drift-enterprise}/SKILL.md \
  ../{countergreen,assertide,keelpin,riskweir}/SKILL.md SKILL.md --format json
```

Observed exit **1** (warnings): **11 skills, 0 hard findings, 10 warnings, 0 unmitigated overlaps, 0 advisory anti-cap notes**. Wall time **74.15 ms** for one process, including interpreter startup, discovery, analysis, JSON, and subprocess capture (`perf_counter_ns`, not included in the deterministic receipt). Report SHA-256: `e192aa02e33763f29fb1495bc0ce310e3b90f95dc0c3fe593095b3683db38672`.

## Observed metrics

| Skill | Bytes | Chars | Words | Chars/4 | Words×1.33 | Budget estimate | Local links OK/total | Directed sibling exclusions | Declared cues |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| assertide | 5,655 | 5,652 | 639 | 1413.00 | 849.87 | 1413 | 3/3 | 4/10 | owner null, no action authority |
| countergreen | 5,592 | 5,586 | 641 | 1396.50 | 852.53 | 1397 | 7/7 | 8/10 | owner null |
| drift | 5,154 | 5,152 | 677 | 1288.00 | 900.41 | 1288 | 5/5 | 8/10 | — |
| drift-enterprise | 1,496 | 1,488 | 187 | 372.00 | 248.71 | 372 | 0/0 | 4/10 | — |
| drift-fleet | 4,796 | 4,794 | 636 | 1198.50 | 845.88 | 1199 | 2/2 | 8/10 | read-only |
| drift-pro | 1,487 | 1,479 | 189 | 369.75 | 251.37 | 370 | 0/0 | 4/10 | — |
| drift-recall | 4,254 | 4,250 | 586 | 1062.50 | 779.38 | 1063 | 2/2 | 8/10 | read-only |
| drift-review | 5,013 | 5,007 | 688 | 1251.75 | 915.04 | 1252 | 2/2 | 8/10 | — |
| keelpin | 5,649 | 5,647 | 678 | 1411.75 | 901.74 | 1412 | 6/6 | 8/10 | owner null, no action authority |
| riskweir | 4,893 | 4,887 | 595 | 1221.75 | 791.35 | 1222 | 5/5 | 8/10 | owner null, no action authority, read-only |
| tarebeam | 3,418 | 3,417 | 425 | 854.25 | 565.25 | 855 | 6/6 | 10/10 | owner null, no action authority, read-only |

All **38/38** checked local links resolve. All budgets pass the portfolio default of 1,500 estimated tokens; Assertide is closest at 1,413. Across 110 directional sibling pairs, **78** explicit exclusions were found (70.91%), including mutual exclusion between `drift-fleet` and `drift-recall`. Remaining warnings are mainly manual-only compatibility aliases (`drift-pro`, `drift-enterprise`) and do not mandate prose fixes.

Of 55 undirected pairs, one reaches the 0.20 overlap threshold. Its lexical overlap remains visible and is statically mitigated:

| Pair (highest six scores) | Unigram Jaccard | Bigram Jaccard | Weighted score | Mutual exclusion | Both manual-only |
| --- | ---: | ---: | ---: | --- | --- |
| drift-enterprise / drift-pro | 0.809524 | 0.500000 | 0.608333 | No | Yes |
| drift-fleet / drift-recall | 0.120000 | 0.055556 | 0.078111 | No | No |
| drift / drift-enterprise | 0.102564 | 0.025000 | 0.052147 | No | No |
| drift / drift-pro | 0.102564 | 0.025000 | 0.052147 | No | No |
| drift / drift-review | 0.108696 | 0.020000 | 0.051043 | Yes | No |
| drift / drift-fleet | 0.106383 | 0.020000 | 0.049979 | Yes | No |

Both compatibility aliases declare `disable-model-invocation: true`. Tarebeam recognizes that shared declaration without changing either alias, assuming a host honors the metadata. Native host enforcement was not tested. Authority cues are textual, and missing cues do **not** establish missing safeguards. This run did not enable `--require-authority-guard`.

The next evidence step is a frozen paired capture across a strong stable baseline, a no-skill arm, and a candidate, using the [protocol](../references/method-and-protocol.md).

## Evidence Tier Distinction (Static vs. Sanitized Replay vs. Live Capture)

To avoid overclaiming across heterogeneous evidence sources, Tarebeam separates three evidence tiers explicitly:

1. **Static metadata inspection (this report):** offline parsing of `SKILL.md` budgets, local links, lexical overlap, and optional `agents/openai.yaml` declarations. Zero model calls; never establishes live routing or authority enforcement.
2. **Sanitized offline fixture &amp; holdout replay ([`examples/multi-runner-holdout/`](../examples/multi-runner-holdout/README.md)):** deterministic 3-arm (`no_skill`, `stable`, `candidate`) replay across `Codex`, `Claude Code`, and `Copilot` event shapes with executable oracles (`126` verified checks), negative/ambiguous no-trigger prompts, interrupted-vs-abstention separation, failure-inclusive cost per success, multi-step constraint-loss tracking, and advisory `evidence/1` (`tarebeam.eval@1`) export verified for 100% 2× offline repeatability. Validates adapters, statistics, and replay determinism only — **not** live model quality on `Codex` or `Claude Code`.
3. **Live isolated runner collection (historical &amp; future):** historical live experiments are strictly bounded to 624 isolated `copilot_cli` runs on two models (`claude-haiku-4.5` and `gpt-6.3-astra`) and do not establish cross-runner generalization. Live multi-runner collection on `Codex` and `Claude Code` and independent third-party PR pilots remain future work.

## Local performance checks

Seven fresh processes each for `python3 -B scripts/tarebeam.py --help` and `--version` (measured on the v0.1.0 baseline): on CPU 2 (inherited affinity on the shared Linux host), p50 **77.36 ms** and **69.75 ms**, respectively. An unpinned run during host contention measured **207.37 ms** and **174.88 ms**. These measurements include Python startup; the fast flags do not import the argument parser or analysis kernel.

On the same pinned CPU, five fresh scans of 20 synthetic skills took **489.28 ms p50**, **973.68 ms max**, including JSON rendering. The offline demo took **470.76 ms p50**, **668.41 ms max** across five runs.
