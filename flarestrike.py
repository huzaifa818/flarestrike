#!/usr/bin/env python3
"""FlareStrike: scoped fingerprinting, detection, operator review and reporting."""

import argparse
import sys

from rich.console import Console
from rich.markup import escape

from core import updater
from core.scope import Scope
from modules import detection, evidence, exploit_match, fingerprint, msf_assist, operator_gate
from reporters.json_report import write_report

console = Console()
__version__ = "1.1.0"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="FlareStrike",
        description="Authorized IPv4 fingerprinting and vulnerability triage pipeline.",
        epilog=(
            "Examples:\n"
            "  python3 flarestrike.py -t 192.0.2.10 --confirm-scope\n"
            "  python3 flarestrike.py -t 192.0.2.0/28 --confirm-scope\n"
            "  python3 flarestrike.py --update"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"FlareStrike {__version__}")
    parser.add_argument(
        "-t", "--target",
        help="Authorized IPv4 address or bounded IPv4 CIDR",
    )
    parser.add_argument("--confirm-scope", action="store_true", help="Required authorization confirmation flag")
    parser.add_argument("--out-dir", default="outputs", help="Directory for reports and evidence artifacts")
    parser.add_argument(
        "--update", action="store_true",
        help="Update FlareStrike to the latest version from GitHub, then exit",
    )
    args = parser.parse_args(argv)
    if not args.update and not args.target:
        parser.error("-t/--target is required (or use --update)")
    return args


def main(argv=None) -> int:
    # `python3 flarestrike.py update` works too, like other tools.
    if argv is None:
        argv = sys.argv[1:]
    if list(argv) == ["update"]:
        return updater.update()

    args = parse_args(argv)
    if args.update:
        return updater.update()

    if not args.confirm_scope:
        console.print("[red]--confirm-scope is required. Refusing to run.[/red]")
        return 2

    try:
        scope = Scope(target_ip=args.target)
    except ValueError as exc:
        console.print(f"[red]Invalid scope: {escape(str(exc))}[/red]")
        return 2

    if not scope.confirm():
        return 3

    target = scope.target
    console.rule("[bold green]FlareStrike — Starting[/bold green]")
    try:
        fp = fingerprint.scan(target, scope)
        stages = {
            "fingerprint": {
                "ran": True,
                "discovery": fp.get("discovery", ""),
                "services": len(fp.get("services", [])),
                "warnings": fp.get("warnings", []),
            }
        }

        if fp.get("services"):
            findings, stages["detection"] = detection.detect(target, fp["services"], scope)
            matches, stages["exploit_match"] = exploit_match.match_exploits(fp["services"])
            selected = operator_gate.present_and_select(matches)
        else:
            # A completed scan with no open services is a real result:
            # still write the report so the run is documented.
            console.print("[yellow]No open services were fingerprinted.[/yellow]")
            findings, matches, selected = [], [], []
            stages["detection"] = {"tool": "nuclei", "ran": False,
                                    "error": "No open services to check."}
            stages["exploit_match"] = {"tool": "exploit-match", "ran": False,
                                       "error": "No open services to match."}

        rc_files = msf_assist.generate_rc(target, selected, args.out_dir) if selected else []
        evidence_records = [
            evidence.capture_rc_output(rc_file, target, args.out_dir)
            for rc_file in rc_files
        ]
        evidence_paths = [record["path"] for record in evidence_records]
        report_path = write_report(
            target,
            fp,
            findings,
            matches,
            selected,
            rc_files,
            args.out_dir,
            evidence_files=evidence_paths,
            scope_confirmed=scope.confirmed,
            stages=stages,
            version=__version__,
        )
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted by operator.[/red]")
        return 130
    except (PermissionError, RuntimeError, OSError, ValueError) as exc:
        console.print(f"[red]Pipeline stopped safely: {escape(str(exc))}[/red]")
        return 1

    console.rule("[bold green]FlareStrike — Complete[/bold green]")
    console.print(f"[green]Report: {escape(report_path)}[/green]")
    console.print(
        "[yellow]Exploit candidates and RC files are review-only. "
        "FlareStrike does not execute exploits or collect session proof.[/yellow]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
