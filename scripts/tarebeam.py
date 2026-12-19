#!/usr/bin/env python3
"""Command-line entry point; load the analysis kernel only after parsing."""
import sys

VERSION = "0.6.0"
ADAPTERS = ("auto", "copilot_cli", "claude_code", "codex", "neutral")
SCOPES = ("three_arm", "two_arm_edit", "two_arm_new_skill")
COEXISTENCE_SCOPES = ("isolated", "full_catalog")

HELP = """usage: tarebeam [-h] [--version] {inspect,compare,matrix,verify,export-evidence,doctor} ...

Offline Agent Skill assurance

commands:
  inspect          Inspect local skill metadata and routing
  compare          Compare paired offline task traces
  matrix           Synthesize verified compare receipts across model tiers
  verify           Verify a local report receipt or evidence/1 envelope
  export-evidence  Export an advisory evidence/1 (tarebeam.eval@1) envelope
  doctor           Show the local runtime and supported adapters

options:
  -h, --help  Show this help message
  --version   Show the Tarebeam version

Run 'tarebeam <command> --help' for command options."""


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv in (["-h"], ["--help"]):
        print(HELP)
        return 0
    if argv == ["--version"]:
        print(f"tarebeam {VERSION}")
        return 0

    import argparse

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(3, f"{self.prog}: error: {message}\n")

    parser = Parser(prog="tarebeam", description="Offline Agent Skill assurance")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    inspect = commands.add_parser("inspect", help="Inspect local skill metadata and routing")
    inspect.add_argument("paths", nargs="+")
    inspect.add_argument("--max-tokens", type=int, default=1500)
    inspect.add_argument("--require-authority-guard", action="store_true")
    inspect.add_argument("--format", choices=("brief", "md", "json", "both"), default="brief")

    compare = commands.add_parser("compare", help="Compare paired offline task traces")
    compare.add_argument("--base-traces")
    compare.add_argument("--head-traces", required=True)
    compare.add_argument("--no-skill-traces")
    compare.add_argument("--manifest")
    compare.add_argument("--policy")
    compare.add_argument("--harness-profile", help="external tarebeam.harness-profile/1 JSON extending client event rules")
    compare.add_argument("--scope", choices=SCOPES, default=None)
    compare.add_argument("--coexistence-scope", choices=COEXISTENCE_SCOPES, default=None)
    compare.add_argument("--fpr-limit", type=float, default=None)
    compare.add_argument("--adapter", choices=ADAPTERS, default="auto")
    compare.add_argument("--format", choices=("brief", "md", "pr-md", "json", "both"), default="brief")

    matrix_cmd = commands.add_parser("matrix", help="Synthesize verified compare receipts across model tiers")
    matrix_cmd.add_argument("--receipt", action="append", required=True, help="tier=path (repeat at least twice)")
    matrix_cmd.add_argument("--format", choices=("brief", "md", "pr-md", "json", "both"), default="brief")

    verify = commands.add_parser("verify", help="Verify a local report receipt or evidence/1 envelope")
    verify.add_argument("--report", required=True)
    verify.add_argument("--input", action="extend", nargs="+", default=[])
    verify.add_argument("--json", action="store_true")

    export_ev = commands.add_parser(
        "export-evidence",
        help="Export an advisory evidence/1 (tarebeam.eval@1) envelope (RFC 8785 JCS)",
    )
    export_ev.add_argument("--report", required=True)
    export_ev.add_argument("--input", action="extend", nargs="+", default=[])
    export_ev.add_argument("--oracle-mode", choices=("executable", "judge", "mixed"), default=None)
    export_ev.add_argument("--judge-disagreements", type=int, default=None)
    export_ev.add_argument("--format", choices=("json", "jcs"), default="json")
    export_ev.add_argument("--output", default=None)

    doctor = commands.add_parser("doctor", help="Show the local runtime, adapters, or preflight traces")
    doctor.add_argument("--check-traces", action="extend", nargs="+", default=[])
    doctor.add_argument("--manifest")
    doctor.add_argument("--harness-profile", help="external tarebeam.harness-profile/1 JSON extending client event rules")
    doctor.add_argument("--adapter", choices=ADAPTERS, default="auto")
    doctor.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if sys.version_info < (3, 11):
        parser.error("Python 3.11 or newer is required")
    if args.command == "inspect" and args.max_tokens < 1:
        parser.error("--max-tokens must be positive")
    if args.command == "compare":
        if args.policy and (args.scope is not None or args.fpr_limit is not None or args.coexistence_scope is not None):
            parser.error("cannot combine --policy with --scope, --coexistence-scope, or --fpr-limit; select or edit a named policy file")
        if args.fpr_limit is not None and not (0.0 <= args.fpr_limit <= 1.0):
            parser.error("--fpr-limit must be between 0 and 1")

    import tarebeam_core as core

    try:
        if args.command == "doctor":
            if args.check_traces:
                preflight = {
                    "version": VERSION,
                    **core.check_traces_preflight(
                        args.check_traces, args.manifest, args.adapter,
                        harness_profile_path=args.harness_profile,
                    ),
                    **core.AUTHORITY,
                }
                if args.json:
                    print(core.pretty(preflight))
                else:
                    status = preflight["identity"]["status"]
                    arms = ", ".join(preflight["arms_present"])
                    conflicts = ", ".join(preflight["identity"]["conflicts"]) or "none"
                    missing = ", ".join(preflight["missing_metadata_fields"]) or "none"
                    print(f"Tarebeam preflight: arms=[{arms}] · identity={status} · conflicts={conflicts} · missing_metadata=[{missing}]")
                return 0 if preflight["ok"] else 2
            report = {"version": VERSION, "python": sys.version.split()[0], "python_minimum": "3.11",
                      "dependencies": [], "adapters": list(ADAPTERS[1:]), "scopes": list(SCOPES), **core.AUTHORITY}
            print(core.pretty(report) if args.json else f"Tarebeam {VERSION} · Python {report['python']} · offline")
            return 0
        if args.command == "verify":
            detailed = core.verify_detailed(args.report, args.input)
            print(core.pretty(detailed) if args.json else detailed["reason"])
            return 0 if detailed["valid"] else 2
        if args.command == "export-evidence":
            from pathlib import Path
            from tarebeam_evidence import export_evidence, jcs_canonical
            envelope = export_evidence(
                args.report,
                args.input,
                oracle_mode=args.oracle_mode,
                judge_disagreements=args.judge_disagreements,
            )
            rendered = jcs_canonical(envelope).decode("utf-8") if args.format == "jcs" else core.pretty(envelope)
            if args.output:
                Path(args.output).write_text(rendered + "\n", encoding="utf-8")
            else:
                print(rendered)
            return 0
        if args.command == "inspect":
            report = core.inspect(args.paths, args.max_tokens, args.require_authority_guard)
            input_paths = None
        elif args.command == "matrix":
            report = core.matrix(args.receipt)
            input_paths = [spec.split("=", 1)[1].strip() for spec in args.receipt if "=" in spec]
        else:
            report = core.compare(
                args.base_traces,
                args.head_traces,
                args.no_skill_traces,
                args.adapter,
                scope=args.scope or "three_arm",
                manifest_path=args.manifest,
                fpr_limit=0.05 if args.fpr_limit is None else args.fpr_limit,
                policy_path=args.policy,
                coexistence_scope=args.coexistence_scope,
                harness_profile_path=args.harness_profile,
            )
            input_paths = [
                p for p in (
                    args.base_traces, args.head_traces, args.no_skill_traces,
                    args.manifest, args.policy, args.harness_profile,
                ) if p
            ]
        if args.format in ("brief", "both"):
            print(core.brief(report), file=sys.stderr if args.format == "both" else sys.stdout)
        if args.format in ("json", "both"):
            print(core.pretty(report))
        if args.format == "md":
            print(core.markdown(report))
        if args.format == "pr-md":
            print(core.pr_markdown(report, input_paths))
        return report["exit_code"]
    except (OSError, ValueError, RecursionError, RuntimeError) as exc:
        print(f"tarebeam: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
