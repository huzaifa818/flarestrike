"""Phase 2 — Nuclei (non-intrusive) + CVE extraction."""
import ipaddress
import json

from rich.console import Console

from core.runner import require_binary, run

console = Console()


def _host(target_ip: str) -> str:
    try:
        return f"[{target_ip}]" if ipaddress.ip_address(target_ip).version == 6 else target_ip
    except ValueError:
        return target_ip


def detect(target_ip: str, services: list, scope) -> list:
    scope.assert_allowed(target_ip)
    require_binary("nuclei")
    console.rule("[bold cyan]PHASE 2 — Vulnerability Detection[/bold cyan]")
    findings = []
    targets = []
    for s in services:
        name = (s.get("service") or "").lower()
        if name in ("http", "https", "http-proxy", "ssl", "ssl/http", "https-alt"):
            scheme = "https" if name.startswith(("https", "ssl")) or s["port"] in (443, 8443) else "http"
            targets.append(f"{scheme}://{_host(target_ip)}:{s['port']}")
    targets = sorted(set(targets))

    if targets:
        console.print(f"[yellow]▸ nuclei — {len(targets)} web target(s), severity=critical,high[/yellow]")
        rc, out, err = run(
            ["nuclei", "-target", ",".join(targets), "-severity", "critical,high",
             "-etags", "dos,intrusive,fuzz", "-jsonl", "-silent", "-rate-limit", "50"],
            timeout=2400,
        )
        for line in out.splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    else:
        console.print("[dim]No web ports — nuclei skipped.[/dim]")

    cves = extract_cves(findings, services)
    console.print(f"[green]✓ {len(findings)} nuclei findings, {len(cves)} CVE(s) referenced.[/green]")
    return findings


def extract_cves(findings: list, services: list) -> list:
    cves, seen = [], set()
    for f in findings:
        info = f.get("info", {}) or {}
        cve_ids = (info.get("classification", {}) or {}).get("cve-id") or []
        if isinstance(cve_ids, str):
            cve_ids = [c.strip() for c in cve_ids.split(",") if c.strip()]
        for cid in cve_ids:
            if cid not in seen:
                seen.add(cid)
                cves.append({
                    "cve": cid,
                    "name": info.get("name"),
                    "severity": info.get("severity"),
                    "matched_at": f.get("matched-at"),
                    "template": f.get("template-id"),
                })
    return cves
