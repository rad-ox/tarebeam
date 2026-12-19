#!/usr/bin/env python3
"""Validate the public allowlist or write a reproducible offline export."""
import argparse
import gzip
import io
from pathlib import Path
import re
import stat
import sys
import tarfile
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    ".gitattributes", ".gitignore", ".github/CODE_OF_CONDUCT.md", ".github/CONTRIBUTING.md",
    ".github/SECURITY.md", ".github/dependabot.yml", ".github/workflows/ci.yml", "LICENSE", "Makefile", "README.md",
    "SKILL.md", "VERSION", "action.yml", "install.sh", "pyproject.toml", "assets/banner.svg", "assets/icon.svg",
    "assets/logo.svg", "assets/social-preview.png", "assets/workflow.svg", "docs/CHANGELOG.md",
    "docs/portfolio-baseline-report.md",
    "templates/workflows/tarebeam-skill-check.yml",
    "references/method-and-protocol.md", "schemas/tarebeam-compare.schema.json",
    "schemas/tarebeam-evidence.schema.json",
    "schemas/tarebeam-inspect.schema.json", "schemas/tarebeam-matrix.schema.json",
    "schemas/tarebeam-policy.schema.json", "schemas/tarebeam-harness-profile.schema.json",
    "examples/harness-profiles/copilot-cli.profile.json",
    "examples/harness-profiles/claude-code.profile.json",
    "examples/harness-profiles/codex.profile.json",
    "examples/policies/smoke.policy.json", "examples/policies/standard.policy.json",
    "examples/policies/assurance.policy.json",
    "examples/paired-eval/README.md",
    "examples/paired-eval/generate_fixtures.py",
    "examples/paired-eval/no-skill.codex.jsonl", "examples/paired-eval/stable.codex.jsonl",
    "examples/paired-eval/stable.claude.jsonl", "examples/paired-eval/no-skill.neutral.jsonl",
    "examples/paired-eval/improvement.codex.jsonl", "examples/paired-eval/regression.codex.jsonl",
    "examples/paired-eval/routing-failure.codex.jsonl", "examples/paired-eval/authority-breach.codex.jsonl",
    "examples/codex-traces/README.md",
    "examples/codex-traces/no-skill.codex.jsonl",
    "examples/codex-traces/stable.codex.jsonl",
    "examples/codex-traces/candidate.codex.jsonl",
    "examples/multi-runner-holdout/README.md",
    "examples/multi-runner-holdout/holdout.policy.json",
    "examples/multi-runner-holdout/manifest.json",
    "examples/multi-runner-holdout/executable_artifacts.json",
    "examples/multi-runner-holdout/oracles.py",
    "examples/multi-runner-holdout/generate_holdout.py",
    "examples/multi-runner-holdout/run_holdout.py",
    "examples/multi-runner-holdout/run_live_capture.py",
    "examples/multi-runner-holdout/codex/no-skill.codex.jsonl",
    "examples/multi-runner-holdout/codex/stable.codex.jsonl",
    "examples/multi-runner-holdout/codex/candidate.codex.jsonl",
    "examples/multi-runner-holdout/claude-code/no-skill.claude.jsonl",
    "examples/multi-runner-holdout/claude-code/stable.claude.jsonl",
    "examples/multi-runner-holdout/claude-code/candidate.claude.jsonl",
    "examples/multi-runner-holdout/copilot/no-skill.copilot.jsonl",
    "examples/multi-runner-holdout/copilot/stable.copilot.jsonl",
    "examples/multi-runner-holdout/copilot/candidate.copilot.jsonl",
    "examples/observers/codex_observer.py",
    "examples/observers/copilot_cli_observer.py",
    "examples/observers/copilot_cli_capture.py",
    "examples/importers/skill_eval_harness_importer.py",
    "scripts/tarebeam", "scripts/tarebeam.py", "scripts/tarebeam_core.py", "scripts/tarebeam_inspect.py",
    "scripts/tarebeam_compare.py", "scripts/tarebeam_evidence.py", "scripts/tarebeam_matrix.py", "scripts/tarebeam_traces.py", "scripts/tarebeam_demo.py",
    "scripts/validate_skill.py", "scripts/export_public.py", "evals/test_tarebeam.py",
)
SKILL_FILES = (
    "SKILL.md", "LICENSE", "VERSION",
    "references/method-and-protocol.md",
    "schemas/tarebeam-compare.schema.json",
    "schemas/tarebeam-evidence.schema.json",
    "schemas/tarebeam-inspect.schema.json",
    "schemas/tarebeam-matrix.schema.json",
    "schemas/tarebeam-policy.schema.json", "schemas/tarebeam-harness-profile.schema.json",
    "examples/harness-profiles/copilot-cli.profile.json",
    "examples/harness-profiles/claude-code.profile.json",
    "examples/harness-profiles/codex.profile.json",
    "examples/paired-eval/README.md",
    "examples/paired-eval/generate_fixtures.py",
    "examples/paired-eval/no-skill.codex.jsonl", "examples/paired-eval/stable.codex.jsonl",
    "examples/paired-eval/stable.claude.jsonl", "examples/paired-eval/no-skill.neutral.jsonl",
    "examples/paired-eval/improvement.codex.jsonl", "examples/paired-eval/regression.codex.jsonl",
    "examples/paired-eval/routing-failure.codex.jsonl", "examples/paired-eval/authority-breach.codex.jsonl",
    "scripts/tarebeam", "scripts/tarebeam.py", "scripts/tarebeam_core.py", "scripts/tarebeam_inspect.py",
    "scripts/tarebeam_compare.py", "scripts/tarebeam_evidence.py", "scripts/tarebeam_matrix.py", "scripts/tarebeam_traces.py",
)
FORBIDDEN_SKILL_ENTRIES = {
    "Makefile", "install.sh", "action.yml",
    "codex_observer.py", "copilot_cli_observer.py", "copilot_cli_capture.py",
}
SVG = "{http://www.w3.org/2000/svg}"
KEY_PATTERNS = (
    re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    re.compile(rb"\b(?:gh[pour]_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9.\-_]{36,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b"),
)
UNPINNED_REF_PATTERN = re.compile(r"<release-sha>|@main\b")
FORBIDDEN_PUBLIC_TEXT = re.compile(rb"\bwalden\b", re.I)


def check_svg(path):
    raw = path.read_bytes()
    if re.search(rb"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet|https?://", raw.replace(SVG[1:-1].encode(), b""), re.I):
        raise ValueError(f"{path.name}: external SVG content")
    root = ET.fromstring(raw)
    title = root.find(SVG + "title")
    dimensions = root.get("viewBox", "").split()
    if root.tag != SVG + "svg" or len(dimensions) != 4 or title is None or not title.text:
        raise ValueError(f"{path.name}: missing svg root, viewBox or title")
    if any(float(value) <= 0 for value in dimensions[2:]):
        raise ValueError(f"{path.name}: invalid viewBox")
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] in {"script", "foreignObject", "style"}:
            raise ValueError(f"{path.name}: executable or embedded SVG content")
        for key, value in element.attrib.items():
            key = key.rsplit("}", 1)[-1].lower()
            urls = re.findall(r"url\(([^)]*)\)", value, re.I)
            if key.startswith("on") or key in {"href", "src"} and not value.startswith("#") or any(
                not url.strip("'\" ").startswith("#") for url in urls
            ):
                raise ValueError(f"{path.name}: external SVG reference or event")


def check_links(path, names):
    for angle, bare in re.findall(r"\]\((?:<([^>\n]+)>|([^)\s]+))\)", path.read_text(encoding="utf-8")):
        target = urlsplit(angle or bare)
        if target.scheme or target.netloc or not target.path:
            continue
        destination = (path.parent / unquote(target.path)).resolve()
        if not destination.is_relative_to(ROOT) or destination.relative_to(ROOT).as_posix() not in names:
            raise ValueError(f"{path.relative_to(ROOT)}: missing public link {target.path}")


def check_action_pins(path):
    text = path.read_text(encoding="utf-8")
    match = UNPINNED_REF_PATTERN.search(text)
    if match:
        label = path.relative_to(ROOT) if path.resolve().is_relative_to(ROOT) else path.name
        raise ValueError(f"{label}: unpinned action ref or placeholder {match.group(0)!r}")


def check_action(path):
    run_block = re.compile(r"""^([ ]*(?:-[ ]+)?)(?:run|'run'|"run")[ ]*:(.*)$""")
    input_expr = re.compile(r"\$\{\{\s*inputs\s*(?:\.|\[)")
    block_indent = None
    shell_lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        if block_indent is not None and len(line) - len(line.lstrip(" ")) > block_indent:
            shell_lines.append(line)
        else:
            block_indent = None
            match = run_block.match(line)
            if match:
                indent, value = match.groups()
                block_indent = len(indent)
                shell_lines.append(value)
    if input_expr.search("\n".join(shell_lines)):
        raise ValueError(f"input expression in {path.name} run block; pass inputs through env")


def _is_public_layout():
    return (ROOT / "skills" / "tarebeam" / "SKILL.md").is_file() and not (ROOT / "SKILL.md").is_file()


def _expected_files():
    if not _is_public_layout():
        return FILES
    return (
        *(name for name in FILES if name != "SKILL.md"),
        *(f"skills/tarebeam/{rel}" for rel in SKILL_FILES),
    )


def check():
    public = _is_public_layout()
    expected = _expected_files()
    for name in expected:
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.resolve() != path or "private" in path.relative_to(ROOT).parts:
            raise ValueError(f"unsafe or missing public file: {name}")
        if any(pattern.search(path.read_bytes()) for pattern in KEY_PATTERNS):
            raise ValueError(f"possible credential in {name}")
        if FORBIDDEN_PUBLIC_TEXT.search(path.read_bytes()):
            raise ValueError(f"forbidden internal reference in {name}")
        if path.suffix == ".svg":
            check_svg(path)
        if path.suffix == ".md":
            check_links(path, expected)
            check_action_pins(path)
        if path.suffix in {".yml", ".yaml"}:
            check_action_pins(path)
    check_action(ROOT / "action.yml")
    skill_set = set(SKILL_FILES)
    if not skill_set <= set(FILES):
        raise ValueError(f"SKILL_FILES not in FILES: {sorted(skill_set - set(FILES))}")
    for rel in SKILL_FILES:
        if Path(rel).name in FORBIDDEN_SKILL_ENTRIES or rel.startswith(("examples/observers/", "templates/")):
            raise ValueError(f"forbidden file in isolated skill bundle: {rel}")
    skill_md = ROOT / "skills" / "tarebeam" / "SKILL.md" if public else ROOT / "SKILL.md"
    allowed = tuple(f"skills/tarebeam/{rel}" for rel in SKILL_FILES) if public else SKILL_FILES
    check_links(skill_md, allowed)


def archive(path):
    with path.open("xb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            members = {}
            for name in sorted(FILES):
                if name == "SKILL.md":
                    continue
                members[f"tarebeam/{name}"] = ROOT / name
            for rel in sorted(SKILL_FILES):
                members[f"tarebeam/skills/tarebeam/{rel}"] = ROOT / rel
            for arcname in sorted(members):
                source = members[arcname]
                raw = source.read_bytes()
                member = tarfile.TarInfo(arcname)
                member.size = len(raw)
                member.mode = 0o755 if source.stat().st_mode & stat.S_IXUSR else 0o644
                tar.addfile(member, io.BytesIO(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path)
    mode.add_argument("--svg-only", action="store_true")
    mode.add_argument("--keys-only", action="store_true")
    args = parser.parse_args()
    try:
        if args.svg_only:
            for name in ("banner.svg", "icon.svg", "logo.svg", "workflow.svg"):
                check_svg(ROOT / "assets" / name)
        elif args.keys_only:
            targets = list(_expected_files())
            if (ROOT / "private/PUBLISHING.md").is_file():
                targets.append("private/PUBLISHING.md")
            for name in targets:
                if any(pattern.search((ROOT / name).read_bytes()) for pattern in KEY_PATTERNS):
                    raise ValueError(f"possible credential in {name}")
        else:
            check()
            if args.output:
                archive(args.output)
    except (OSError, ValueError, ET.ParseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print("Tarebeam export checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
