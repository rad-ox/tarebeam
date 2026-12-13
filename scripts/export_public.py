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
    "SKILL.md", "VERSION", "install.sh", "pyproject.toml", "assets/banner.svg", "assets/icon.svg",
    "assets/logo.svg", "assets/social-preview.png", "assets/workflow.svg", "docs/CHANGELOG.md",
    "docs/portfolio-baseline-report.md",
    "references/method-and-protocol.md", "schemas/tarebeam-compare.schema.json",
    "schemas/tarebeam-inspect.schema.json", "schemas/tarebeam-matrix.schema.json",
    "schemas/tarebeam-policy.schema.json",
    "examples/policies/smoke.policy.json", "examples/policies/standard.policy.json",
    "examples/policies/assurance.policy.json",
    "examples/paired-eval/README.md",
    "examples/paired-eval/generate_fixtures.py",
    "examples/paired-eval/no-skill.codex.jsonl", "examples/paired-eval/stable.codex.jsonl",
    "examples/paired-eval/stable.claude.jsonl", "examples/paired-eval/no-skill.neutral.jsonl",
    "examples/paired-eval/improvement.codex.jsonl", "examples/paired-eval/regression.codex.jsonl",
    "examples/paired-eval/routing-failure.codex.jsonl", "examples/paired-eval/authority-breach.codex.jsonl",
    "examples/observers/copilot_cli_observer.py",
    "examples/observers/copilot_cli_capture.py",
    "examples/importers/skill_eval_harness_importer.py",
    "scripts/tarebeam", "scripts/tarebeam.py", "scripts/tarebeam_core.py", "scripts/tarebeam_inspect.py",
    "scripts/tarebeam_compare.py", "scripts/tarebeam_matrix.py", "scripts/tarebeam_traces.py", "scripts/tarebeam_demo.py",
    "scripts/validate_skill.py", "scripts/export_public.py", "evals/test_tarebeam.py",
)
SVG = "{http://www.w3.org/2000/svg}"
KEY_PATTERNS = (
    re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    re.compile(rb"\b(?:gh[pour]_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9.\-_]{36,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b"),
)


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


def check():
    for name in FILES:
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.resolve() != path or "private" in path.relative_to(ROOT).parts:
            raise ValueError(f"unsafe or missing public file: {name}")
        if any(pattern.search(path.read_bytes()) for pattern in KEY_PATTERNS):
            raise ValueError(f"possible credential in {name}")
        if path.suffix == ".svg":
            check_svg(path)
        if path.suffix == ".md":
            check_links(path, FILES)


def archive(path):
    with path.open("xb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for name in sorted(FILES):
                source = ROOT / name
                raw = source.read_bytes()
                member = tarfile.TarInfo(f"tarebeam/{name}")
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
            targets = list(FILES)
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
