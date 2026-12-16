"""Nuclei detection using an explicit, scope-checked target list."""

import json
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from core.runner import require_binary, run
from rich.console import Console

console = Console()
WEB_SERVICES = {"http", "https", "http-proxy", "ssl"}


def build_web_targets(target_ip: str, services: list[dict], scope) -> list[str]:
    """Build deduplicated HTTP(S) URLs from discovered host/port pairs."""
    targets: set[str] = set()
    for service in services:
        service_name = str(service.get("service", "")).lower()
        if service_name not in WEB_SERVICES:
            continue
        host = service.get("host") or target_ip
        if host == target_ip and "/" in target_ip:
            raise ValueError("Service record is missing its discovered host address for a CIDR target.")
        scope.assert_allowed(host)
        try:
            port = int(service["port"])
        except (KeyError, TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        scheme = "https" if port in (443, 8443) or service_name in ("https", "ssl") else "http"
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        url = f"{scheme}://{host}" if default_port else f"{scheme}://{host}:{port}"
        targets.add(url)
    return sorted(targets)


def detect(target_ip: str, services: list[dict], scope) -> list[dict]:
    scope.assert_allowed(target_ip)
    targets = build_web_targets(target_ip, services, scope)
    if not targets:
        console.print("[dim]No in-scope web services; nuclei skipped.[/dim]")
        return []

    nuclei = require_binary("nuclei")
    console.rule("[bold cyan]PHASE 2 — Vulnerability Detection[/bold cyan]")
    console.print(f"[yellow]Scanning {len(targets)} in-scope web target(s), high/critical only.[/yellow]")

    # Nuclei -list accepts one URL per line; do not join URLs with commas.
    target_file = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".txt",
            prefix="flarestrike-targets-", delete=False
        ) as handle:
            target_file = Path(handle.name)
            handle.write("\n".join(targets) + "\n")

        rc, out, err = run(
            [
                nuclei, "-list", str(target_file),
                "-severity", "critical,high",
                "-exclude-tags", "dos,intrusive,fuzz",
                "-no-interactsh",
                "-jsonl", "-silent",
                "-rate-limit", "10",
                "-concurrency", "5",
            ],
            timeout=2400,
        )
        if rc != 0:
            detail = (err or out).strip()[-1200:]
            raise RuntimeError(f"nuclei failed with exit code {rc}. {detail}")

        findings = []
        for line in out.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                matched = record.get("matched-at") or record.get("host")
                if matched:
                    host = urlsplit(matched).hostname or matched.split(":", 1)[0]
                    scope.assert_allowed(host)
                findings.append(record)
    finally:
        if target_file is not None:
            target_file.unlink(missing_ok=True)

    cves = extract_cves(findings, services)
    console.print(
        f"[green]Detection completed: {len(findings)} finding(s), "
        f"{len(cves)} CVE reference(s).[/green]"
    )
    return findings


def extract_cves(findings: list[dict], services: list[dict]) -> list[dict]:
    """Return deduplicated CVE metadata exposed by parsed Nuclei records."""
    cves: list[dict] = []
    seen: set[str] = set()
    for finding in findings:
        info = finding.get("info") or {}
        classification = info.get("classification") or {}
        values = classification.get("cve-id") or []
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            continue
        for cve_id in values:
            if not isinstance(cve_id, str) or cve_id in seen:
                continue
            seen.add(cve_id)
            cves.append(
                {
                    "cve": cve_id,
                    "name": info.get("name"),
                    "severity": info.get("severity"),
                    "matched_at": finding.get("matched-at"),
                    "template": finding.get("template-id"),
                }
            )
    return cves
