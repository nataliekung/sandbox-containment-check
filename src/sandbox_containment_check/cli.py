"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sandbox_containment_check import __version__, registry, report, spec
from sandbox_containment_check.model import FAIL, WARN, Context, Policy, PolicyError, split_target


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sandbox-containment-check",
        description="Read-only checks that a sandbox contains the code running inside it.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def output_options(p: argparse.ArgumentParser) -> None:
        p.add_argument("--output", "-o", help="write the report here instead of stdout")
        p.add_argument("--format", choices=["json", "text"], default="json")
        p.add_argument(
            "--fail-on",
            choices=[FAIL, WARN],
            default=FAIL,
            help="lowest status that makes the exit code non-zero (default: fail)",
        )

    scan = sub.add_parser("scan", help="run the checks from inside the sandbox")
    scan.add_argument("--policy", help="JSON policy file")
    scan.add_argument(
        "--egress-probe",
        action="append",
        metavar="HOST:PORT",
        help="replace the default egress probe targets (repeatable)",
    )
    scan.add_argument("--check", action="append", metavar="ID", help="run only these checks (repeatable)")
    output_options(scan)

    lint = sub.add_parser("lint-spec", help="find storage shared across tenants in pod or container specs")
    lint.add_argument("files", nargs="+", help="`kubectl get pods -o json` or `docker inspect` output; - for stdin")
    lint.add_argument(
        "--tenant-label",
        default="tenant",
        help="label that names the tenant (default: tenant; falls back to namespace or container)",
    )
    output_options(lint)

    sub.add_parser("list-checks", help="list the in-sandbox checks")
    return parser


def _emit(rep: dict, args: argparse.Namespace) -> int:
    text = report.render(rep, args.format)
    if args.output:
        Path(args.output).write_text(text + "\n")
    else:
        print(text)
    return report.exit_code(rep, args.fail_on)


def _scan(args: argparse.Namespace) -> int:
    policy = Policy.load(args.policy) if args.policy else Policy()
    if args.egress_probe:
        for target in args.egress_probe:
            split_target(target)
        policy.egress_probes = args.egress_probe
    results = registry.run_checks(Context(policy=policy), only=args.check)
    rep = report.build("scan", results, {"policy": vars(policy)})
    return _emit(rep, args)


def _read_json(name: str):
    text = sys.stdin.read() if name == "-" else Path(name).read_text()
    return json.loads(text)


def _lint(args: argparse.Namespace) -> int:
    documents = [_read_json(f) for f in args.files]
    result = spec.lint(documents, args.tenant_label)
    return _emit(report.build("lint-spec", [result], {"inputs": args.files}), args)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "list-checks":
            for chk in registry.load().values():
                print(f"{chk.id:<20}  {chk.title}")
            print(f"{spec.CHECK_ID:<20}  {spec.TITLE} (lint-spec)")
            return report.EXIT_OK
        if args.command == "scan":
            return _scan(args)
        return _lint(args)
    except (PolicyError, spec.SpecError, KeyError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return report.EXIT_USAGE
