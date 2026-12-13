#!/usr/bin/env python3
"""Check the shipped Tarebeam skill budget and routing boundary."""
import argparse
from pathlib import Path
import re
import sys

from tarebeam_core import AUTHORITY, inspect, pretty
from tarebeam_inspect import excluded_by, routing_text

ROOT = Path(__file__).resolve().parents[1]
SIBLINGS = ("drift", "countergreen", "assertide", "keelpin", "riskweir", "walden", "skill-authoring")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill-dir", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    skill_dir = args.skill_dir
    if skill_dir is None:
        skill_dir = ROOT / "skills" / "tarebeam" if (ROOT / "skills" / "tarebeam" / "SKILL.md").is_file() else ROOT
    skill_md = skill_dir / "SKILL.md"
    report = inspect([skill_md], 1400, True)
    skill = report["skills"][0]
    errors = [issue["code"] for issue in skill["issues"] if issue["severity"] == "error"]
    if skill["name"] != "tarebeam":
        errors.append("skill_name_mismatch")
    if skill["chars"] > 5500:
        errors.append("char_budget")
    if not {"owner_decision_null", "action_authority_none"} <= set(skill["authority_guards"]):
        errors.append("explicit_authority_envelope_missing")
    _, exclusions = routing_text(skill["description"])
    errors.extend(f"missing_anti_trigger:{sibling}" for sibling in SIBLINGS if not excluded_by(exclusions, sibling))
    for link in re.findall(r"\]\(([^)]+)\)", skill_md.read_text(encoding="utf-8")):
        if not (skill_dir / link.split("#", 1)[0]).is_file():
            errors.append(f"broken_link:{link}")
    output = {"valid": not errors, "errors": errors, "bytes": skill["bytes"], "chars": skill["chars"],
              "estimated_tokens": skill["estimated_tokens"], **AUTHORITY}
    print(pretty(output) if args.json else f"Tarebeam skill: {'; '.join(errors) or 'valid'}")
    return 0 if not errors else 2


if __name__ == "__main__":
    sys.exit(main())
