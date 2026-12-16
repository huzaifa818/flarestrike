"""Nuclei detection using an explicit, scope-checked target list.

Nuclei is optional: when it is missing or fails, the stage is skipped with
a clear status instead of stopping the whole pipeline. The returned status
distinguishes "ran, no findings" from "did not run".
"""

import json
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from core.runner import INSTALL_HINTS, find_binary, run
from rich.console import Console
from rich.markup import escape

console = Console()
# Generic "ssl" identifies TLS, not HTTP. Do not send arbitrary TLS services
# to Nuclei as though they were web applications.
WEB_SERVICES = {"http", "https", "http-proxy", "https-alt", "ssl/http", "ssl/https"}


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
        scheme = "https" if port in (443, 8443) or service_name in ("https", "https-alt", "ssl/http", "ssl/https") else "http"
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        url = f"{scheme}://{host}" if default_port else f"{scheme}://{host}:{port}"
        targets.add(url)
    return sorted(targets)


def detect(target_ip: str, services: list[dict], scope) -> tuple[list[dict], dict]:
    """Run Nuclei when possible. Returns (findings, stage_status)."""
    scope.assert_allowed(target_ip)
    targets = build_web_targets(target_ip, services, scope)
    status = {"tool": "nuclei", "ran": False, "targets": targets, "findings": 0, "error": ""}
    if not targets:
        status["error"] = "No in-scope HTTP services; nuclei skipped."
        console.print("[dim]No in-scope HTTP services; nuclei skipped.[/dim]")
        return [], status

    nuclei = find_binary("nuclei")
    if not nuclei:
        status["error"] = (
            "nuclei not found; vulnerability detection skipped. "
            f"Install it with: {INSTALL_HINTS['nuclei']}"
        )
        console.print(f"[yellow]{escape(status['error'])}[/yellow]")
        return [], status

    console.rule("[bold cyan]PHASE 2 — VULNERABILITY DETECTION[/bold cyan]")
    console.print(f"[yellow]Scanning {len(targets)} in-scope HTTP target(s), high/critical only.[/yellow]")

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
            live_output=True,
            progress_label="Nuclei: checking in-scope web services",
            show_output=False,
        )
        if rc != 0:
            detail = (err or out).strip()[-800:]
            status["error"] = f"nuclei failed with exit code {rc}; detection skipped. {detail}"
            console.print(f"[yellow]{escape(status['error'])}[/yellow]")
            return [], status

        findings = []
        dropped = 0
        for line in out.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            matched = record.get("matched-at") or record.get("host")
            if matched:
                host = urlsplit(str(matched)).hostname or str(matched).split(":", 1)[0]
                if not scope.is_allowed(host):
                    dropped += 1
                    continue
            findings.append(record)
        if dropped:
            status["error"] = f"Dropped {dropped} Nuclei record(s) outside confirmed scope."
            console.print(f"[yellow]{escape(status['error'])}[/yellow]")
    finally:
        if target_file is not None:
            target_file.unlink(missing_ok=True)

    status["ran"] = True
    status["findings"] = len(findings)
    cves = extract_cves(findings, services)
    console.print(
        f"[green]Nuclei completed: {len(findings)} finding(s), "
        f"{len(cves)} CVE reference(s).[/green]"
    )
    return findings, status


def extract_cves(findings: list[dict], services: list[dict]) -> list[dict]:
    """Return deduplicated CVE metadata exposed by parsed Nuclei records."""
    cves: list[dict] = []
    seen: set[str] = set()
    for finding in findings:
        info = finding.get("info") or {}
        if not isinstance(info, dict):
            continue
        classification = info.get("classification") or {}
        if not isinstance(classification, dict):
            continue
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
