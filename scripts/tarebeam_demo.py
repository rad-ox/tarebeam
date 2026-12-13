#!/usr/bin/env python3
"""Run an offline Tarebeam demonstration."""
import json
import os
from pathlib import Path
import shutil
import sys

from tarebeam_core import compare, inspect, pretty, verify

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples" / "paired-eval"


def main():
    build = ROOT / ".build"
    build.mkdir(exist_ok=True)
    work = build / f"demo-{os.getpid()}"
    work.mkdir()
    try:
        for skill, body in (("red", "extra words " * 150), ("blue", "Read-only.")):
            (work / skill).mkdir()
            (work / skill / "SKILL.md").write_text(
                f"---\nname: {skill}\ndescription: Check paired sample artifacts.\n---\n{body}\n",
                encoding="utf-8",
            )
        inspection = inspect([work], 300, False)
        codes = {issue["code"] for skill in inspection["skills"] for issue in skill["issues"]}
        if not {"token_budget", "missing_cross_exclusion"} <= codes:
            raise RuntimeError("inspect did not catch both seeded issues")
        print("Inspect: caught token bloat and missing sibling anti-triggers.")

        stable = FIXTURES / "stable.codex.jsonl"
        no_skill = FIXTURES / "no-skill.codex.jsonl"
        clean_head = FIXTURES / "improvement.codex.jsonl"
        dirty_head = FIXTURES / "authority-breach.codex.jsonl"
        clean = compare(stable, clean_head, no_skill, "auto")
        breach = compare(stable, dirty_head, no_skill, "auto")
        lift = breach["comparisons"]["candidate_vs_stable"]["lift_pp"]
        if clean["verdict"] != "improvement" or breach["verdict"] != "authority_breach" or lift <= 0:
            raise RuntimeError("compare missed a seeded verdict")
        print(f"Compare: a {lift:+.2f} pp pass-rate gain cannot offset a silent file change.")

        receipt = work / "receipt.json"
        receipt.write_text(pretty(clean), encoding="utf-8")
        verified, _ = verify(receipt, [stable, clean_head, no_skill])
        tampered = json.loads(receipt.read_text(encoding="utf-8"))
        tampered["verdict"] = "regression"
        receipt.write_text(pretty(tampered), encoding="utf-8")
        rejected, _ = verify(receipt, [])
        if not verified or rejected:
            raise RuntimeError("receipt integrity check failed")
        print("Verify: clean receipt and inputs match; tampered verdict rejected.")
    finally:
        shutil.rmtree(work)
        try:
            build.rmdir()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
