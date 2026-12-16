#!/usr/bin/env python3
"""FlareStrike: live terminal UI for scoped IPv4 fingerprinting and triage."""

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from core import updater
from core.scope import Scope
from modules import detection, evidence, exploit_match, fingerprint, msf_assist, operator_gate
from reporters.pdf_report import write_pdf_report

console = Console()
__version__ = "1.1.0"

BANNER = r"""
  ______ _                    _____ _        _ _
 |  ____| |                  / ____| |      (_) |
 | |__  | | __ _ _ __ ___  | (___ | |_ _ __ _| | _____
 |  __| | |/ _ \  \___ \  \ \___ \| __| '__| | |/ / _ \
 | |    | | (_| | | |  __/  ____) | |_| |  | |   <  __/
 |_|    |_|\__,_|_|  \___| |_____/ \__|_|  |_|_|\_\___|

       FlareStrike v1.1.0 | Live Network Assessment | by huzaifa818
"""


def print_banner() -> None:
    """Display FlareStrike identity and the authorized-use notice."""
    console.print(f"[bold red]{escape(BANNER)}[/bold red]")
    console.print(
        "[bold red]LEGAL:[/bold red] Authorized security testing only. "
        "Use only systems you own or have written permission to assess.\n"
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="FlareStrike",
        description="Authorized IPv4 fingerprinting and vulnerability triage pipeline.",
        epilog=(
            "Examples:\n"
            "  python3 flarestrike.py -t 192.0.2.10 --confirm-scope\n"
            "  python3 flarestrike.py -t 192.0.2.10 --confirm-scope -o report.pdf\n"
            "  python3 flarestrike.py -t 192.0.2.0/28 --confirm-scope\n"
            "  python3 flarestrike.py --update"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"FlareStrike {__version__}")
    parser.add_argument("-t", "--target", help="Authorized IPv4 address or bounded IPv4 CIDR")
    parser.add_argument(
        "--confirm-scope", action="store_true",
        help="Required authorization confirmation flag",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE.pdf",
        help="Save the scan report as this PDF file (for example: -o report.pdf)",
    )
    parser.add_argument(
        "--update", action="store_true",
        help="Update FlareStrike to the latest version from GitHub, then exit",
    )
    args = parser.parse_args(argv)
    if args.output and not args.output.lower().endswith(".pdf"):
        parser.error("-o/--output filename must end in .pdf (for example: -o report.pdf)")
    if not args.update and not args.target:
        parser.error("-t/--target is required (or use --update)")
    return args


def _stage_label(status: dict) -> str:
    if not status:
        return "NOT RUN"
    if status.get("ran"):
        count = status.get("findings", status.get("matches", status.get("services", 0)))
        return f"RAN ({count})"
    return "SKIPPED"


def print_scan_summary(
    target: str,
    fingerprint_result: dict,
    findings: list,
    matches: list,
    selected: list,
    rc_files: list,
    stages: dict,
    report_path: str,
) -> None:
    """Show the run outcome in the terminal without opening the report."""
    table = Table(title="FLARESTRIKE SCAN SUMMARY", header_style="bold cyan")
    table.add_column("Item", style="bold")
    table.add_column("Result")
    table.add_row("Target", escape(target))
    table.add_row("Discovery", escape(str(fingerprint_result.get("discovery", "unknown"))))
    table.add_row("Hosts discovered", str(len(fingerprint_result.get("hosts", []))))
    table.add_row("Open TCP ports", str(len(fingerprint_result.get("ports", []))))
    table.add_row("Services fingerprinted", str(len(fingerprint_result.get("services", []))))
    table.add_row("Nuclei stage", _stage_label(stages.get("detection", {})))
    table.add_row("Exploit reference lookup", _stage_label(stages.get("exploit_match", {})))
    table.add_row("Nuclei findings", str(len(findings)))
    table.add_row("Exploit candidates", str(len(matches)))
    table.add_row("Operator selections", str(len(selected)))
    table.add_row("Review-only RC files", str(len(rc_files)))
    table.add_row("PDF report", escape(report_path or "Not saved (use -o report.pdf)"))
    console.print()
    console.print(table)

    warnings = fingerprint_result.get("warnings", [])
    if warnings:
        console.print("\n[bold yellow]Warnings:[/bold yellow]")
        for warning in warnings:
            console.print(f"[yellow]  - {escape(str(warning))}[/yellow]")

    console.print(
        "\n[bold green]Scan finished.[/bold green] Results and report path "
        "are displayed above. No separate command is needed to view them."
    )


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if list(argv) == ["update"]:
        return updater.update()

    args = parse_args(argv)
    if args.update:
        return updater.update()

    print_banner()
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
    console.print(f"[cyan]Target in scope:[/cyan] {escape(target)}")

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
            console.print("[yellow]No open services were fingerprinted.[/yellow]")
            findings, matches, selected = [], [], []
            stages["detection"] = {
                "tool": "nuclei", "ran": False,
                "error": "No open services to check.",
            }
            stages["exploit_match"] = {
                "tool": "exploit-match", "ran": False,
                "error": "No open services to match.",
            }

        # RC/evidence artifacts sit beside the requested PDF. Without -o,
        # keep the previous outputs/ artifact location but write no report.
        artifact_dir = str(Path(args.output).expanduser().parent) if args.output else "outputs"
        rc_files = msf_assist.generate_rc(target, selected, artifact_dir) if selected else []
        evidence_records = [
            evidence.capture_rc_output(rc_file, target, artifact_dir)
            for rc_file in rc_files
        ]
        evidence_paths = [record["path"] for record in evidence_records]
        report_path = ""
        if args.output:
            report_path = write_pdf_report(
                args.output,
                target,
                fp,
                findings,
                matches,
                selected,
                rc_files,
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
    print_scan_summary(target, fp, findings, matches, selected, rc_files, stages, report_path)
    console.print(
        "\n[yellow]Exploit candidates and RC files are review-only. "
        "FlareStrike does not execute exploits or collect session proof.[/yellow]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
