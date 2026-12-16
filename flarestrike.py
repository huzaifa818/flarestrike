#!/usr/bin/env python3
"""
FlareStrike — Origin IP → Fingerprint → Detect → Match → Operator Gate → Assist → Evidence → Report
Usage:
    python3 flarestrike.py --target <IP/CIDR> --confirm-scope
"""
import argparse
import sys
from rich.console import Console
from core.scope import Scope
from modules import fingerprint, detection, exploit_match, operator_gate, msf_assist, evidence
from reporters.json_report import write_report

console = Console()

def parse_args():
    p = argparse.ArgumentParser(prog="FlareStrike", description="Authorized PoC pipeline for verified origin IPs.")
    p.add_argument("--target", required=True, help="Origin IP ya CIDR (from FlareTracer)")
    p.add_argument("--confirm-scope", action="store_true", help="Confirm authorized scope (mandatory)")
    p.add_argument("--out-dir", default="outputs", help="Output directory")
    return p.parse_args()

def main():
    args = parse_args()
    if not args.confirm_scope:
        console.print("[red]✗ --confirm-scope flag required. Refusing to run.[/red]")
        sys.exit(2)

    scope = Scope(target_ip=args.target)
    if not scope.confirm():
        sys.exit(3)

    console.rule("[bold green]FlareStrike — Starting[/bold green]")

    fp = fingerprint.scan(args.target, scope)
    if not fp.get("services"):
        console.print("[red]No services found — stopping.[/red]")
        sys.exit(1)

    findings = detection.detect(args.target, fp["services"], scope)
    matches = exploit_match.match_exploits(fp["services"])

    selected = operator_gate.present_and_select(matches)
    rc_files = msf_assist.generate_rc(args.target, selected, args.out_dir) if selected else []

    if rc_files:
        # Evidence skeleton for first RC; operator manually pastes session proof
        evidence.capture_rc_output(rc_files[0], args.target)

    report_path = write_report(
        args.target, fp, findings, matches, selected, rc_files, args.out_dir
    )
    console.rule("[bold green]DONE — PoC Pipeline Complete[/bold green]")
    console.print(f"[green]Report: {report_path}[/green]")
    console.print(
        "[yellow]Reminder: exploitation ka execution operator ki manual responsibility hai. "
        "PoC par rukna hai — persistence/lateral/exfil ka scope authorization mein hona chahiye.[/yellow]"
    )

if __name__ == "__main__":
    main()