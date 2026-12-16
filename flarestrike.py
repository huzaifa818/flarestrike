#!/usr/bin/env python3
"""FlareStrike: scoped fingerprinting, detection, operator review and reporting."""

import argparse
import sys

from rich.console import Console

from core.scope import Scope
from modules import detection, evidence, exploit_match, fingerprint, msf_assist, operator_gate
from reporters.json_report import write_report

console = Console()
__version__ = "1.0.0"


def parse_args():
    parser = argparse.ArgumentParser(
        prog="FlareStrike",
        description="Authorized IPv4 fingerprinting and vulnerability triage pipeline.",
    )
    parser.add_argument("--version", action="version", version=f"FlareStrike {__version__}")
    parser.add_argument("--target", required=True, help="Authorized IPv4 address or bounded IPv4 CIDR")
    parser.add_argument("--confirm-scope", action="store_true", help="Required authorization confirmation flag")
    parser.add_argument("--out-dir", default="outputs", help="Directory for reports and evidence artifacts")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.confirm_scope:
        console.print("[red]--confirm-scope is required. Refusing to run.[/red]")
        return 2

    try:
        scope = Scope(target_ip=args.target)
    except ValueError as exc:
        console.print(f"[red]Invalid scope: {exc}[/red]")
        return 2

    if not scope.confirm():
        return 3

    console.rule("[bold green]FlareStrike — Starting[/bold green]")
    try:
        fp = fingerprint.scan(args.target, scope)
        if not fp.get("services"):
            console.print("[yellow]No open services were fingerprinted. No reportable scan result.[/yellow]")
            return 1

        findings = detection.detect(args.target, fp["services"], scope)
        matches = exploit_match.match_exploits(fp["services"])
        selected = operator_gate.present_and_select(matches)
        rc_files = msf_assist.generate_rc(args.target, selected, args.out_dir) if selected else []

        evidence_records = [
            evidence.capture_rc_output(rc_file, args.target, args.out_dir)
            for rc_file in rc_files
        ]
        evidence_paths = [record["path"] for record in evidence_records]
        report_path = write_report(
            args.target,
            fp,
            findings,
            matches,
            selected,
            rc_files,
            args.out_dir,
            evidence_files=evidence_paths,
            scope_confirmed=scope.confirmed,
        )
    except (PermissionError, RuntimeError, OSError, ValueError) as exc:
        console.print(f"[red]Pipeline stopped safely: {exc}[/red]")
        return 1

    console.rule("[bold green]FlareStrike — Complete[/bold green]")
    console.print(f"[green]Report: {report_path}[/green]")
    console.print(
        "[yellow]Exploit candidates and RC files are review-only. "
        "FlareStrike does not execute exploits or collect session proof.[/yellow]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
