#!/usr/bin/env python3
"""FlareStrike — Origin IP → Fingerprint → Detect → Match → Operator Gate → Assist → Evidence → Report.

Usage:
    python3 flarestrike.py --target <IP/CIDR> --confirm-scope

Sirf authorized targets ke liye. Tool khud exploit nahi chalata;
operator gate par rukta hai aur RC file bana kar deta hai.
"""
import argparse
import sys

from rich.console import Console

from core.scope import Scope
from modules import detection, evidence, exploit_match, fingerprint, msf_assist, operator_gate
from reporters.json_report import write_report

console = Console()
__version__ = "0.1.0"


def parse_args():
    p = argparse.ArgumentParser(prog="FlareStrike",
                                description="Authorized PoC pipeline for verified origin IPs.")
    p.add_argument("--target", required=True, help="Origin IP ya CIDR (from FlareTracer)")
    p.add_argument("--confirm-scope", action="store_true",
                   help="Confirm authorized scope (mandatory)")
    p.add_argument("--out-dir", default="outputs", help="Output directory")
    p.add_argument("--version", action="version", version=f"FlareStrike {__version__}")
    return p.parse_args()


def run_host(host: str, scope: Scope, out_dir: str) -> str:
    fp = fingerprint.scan(host, scope)
    if not fp.get("services"):
        console.print(f"[yellow]No services on {host} — report phir bhi banegi.[/yellow]")
        return write_report(host, fp, [], [], [], [], out_dir)
    findings = detection.detect(host, fp["services"], scope)
    matches = exploit_match.match_exploits(fp["services"])
    selected = operator_gate.present_and_select(matches)
    rc_files = msf_assist.generate_rc(host, selected, out_dir) if selected else []
    ev = evidence.capture_rc_output(rc_files[0], host, out_dir) if rc_files else {}
    return write_report(host, fp, findings, matches, selected, rc_files, out_dir, evidence=ev)


def main():
    args = parse_args()
    if not args.confirm_scope:
        console.print("[red]✗ --confirm-scope flag required. Refusing to run.[/red]")
        sys.exit(2)
    scope = Scope(target_ip=args.target)
    if not scope.confirm():
        sys.exit(3)
    console.rule("[bold green]FlareStrike — Starting[/bold green]")
    reports = []
    for host in scope.hosts():
        console.rule(f"[bold]Host {host}[/bold]")
        try:
            reports.append(run_host(host, scope, args.out_dir))
        except PermissionError as exc:
            console.print(f"[red]{exc}[/red]")
            sys.exit(4)
    console.rule("[bold green]DONE — PoC Pipeline Complete[/bold green]")
    for r in reports:
        console.print(f"[green]Report: {r}[/green]")
    console.print(
        "[yellow]Reminder: exploitation ka execution operator ki manual responsibility hai. "
        "PoC par rukna hai — persistence/lateral/exfil ka scope authorization mein hona chahiye.[/yellow]"
    )


if __name__ == "__main__":
    main()
