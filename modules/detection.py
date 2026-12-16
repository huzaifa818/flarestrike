"""Phase 2 — Nuclei (non-intrusive) + CVE extraction."""
import json
from core.runner import require_binary, run
from rich.console import Console

console = Console()

def detect(target_ip: str, services: list[dict], scope) -> list[dict]:
    scope.assert_allowed(target_ip)
    require_binary("nuclei")

    console.rule("[bold cyan]PHASE 2 — Vulnerability Detection[/bold cyan]")
    findings = []

    # Web-based nuclei scan
    web_ports = [s["port"] for s in services if s["service"] in ("http", "https", "http-proxy", "ssl")]
    targets = []
    for p in web_ports:
        scheme = "https" if p in (443, 8443) else "http"
        targets.append(f"{scheme}://{target_ip}:{p}")

    if targets:
        console.print(f"[yellow]▸ nuclei — {len(targets)} web target(s), severity=critical,high[/yellow]")
        rc, out, err = run(
            [
                "nuclei",
                "-target", ",".join(targets),
                "-severity", "critical,high",
                "-etags", "dos,intrusive,fuzz",
                "-jsonl",
                "-silent",
                "-rate-limit", "50",
            ],
            timeout=2400,
        )
        for line in out.splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    else:
        console.print("[dim]No web ports — nuclei skipped.[/dim]")

    # CVE extraction
    cves = extract_cves(findings, services)
    console.print(f"[green]✓ {len(findings)} nuclei findings, {len(cves)} CVE(s) referenced.[/green]")

    return findings

def extract_cves(findings: list[dict], services: list[dict]) -> list[dict]:
    """Best-effort CVE listing from nuclei output + service version info."""
    cves = []
    seen = set()
    for f in findings:
        info = f.get("info", {})
        cve_ids = info.get("classification", {}).get("cve-id") or []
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