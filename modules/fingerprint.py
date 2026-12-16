"""Authorized IPv4 port discovery and service fingerprinting.

Masscan is preferred when raw-packet privileges are available. Otherwise
Nmap connect scanning is used. Scanner output is streamed to the terminal
while XML is saved separately for reliable parsing.
"""

import ipaddress
import os
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

from core.runner import INSTALL_HINTS, find_binary, run
from rich.console import Console
from rich.markup import escape

console = Console()


def sys_platform_linux() -> bool:
    return os.name == "posix" and Path("/proc/self/status").exists()


def has_raw_socket_privileges() -> bool:
    """Check root or Linux CAP_NET_RAW, allowing non-root file capabilities."""
    if not sys_platform_linux():
        return True
    try:
        if os.geteuid() == 0:
            return True
    except AttributeError:
        return True
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    effective = int(line.split(":", 1)[1].strip(), 16)
                    return bool(effective & (1 << 13))
    except (OSError, ValueError):
        pass
    return False


def parse_masscan_list(text: str) -> dict[str, list[int]]:
    """Parse masscan -oL output into {IPv4 address: [TCP ports]}."""
    discovered: dict[str, set[int]] = defaultdict(set)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].lower() != "open" or parts[1].lower() != "tcp":
            continue
        try:
            port = int(parts[2])
            address = ipaddress.IPv4Address(parts[3])
        except (ValueError, TypeError):
            continue
        if 1 <= port <= 65535:
            discovered[str(address)].add(port)
    return {host: sorted(ports) for host, ports in sorted(discovered.items())}


def parse_nmap_xml(xml_text: str, scope=None) -> list[dict]:
    """Extract open TCP service records while retaining their host address."""
    if not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    services: list[dict] = []
    for host in root.findall("host"):
        address_node = host.find("address[@addrtype='ipv4']")
        if address_node is None:
            continue
        address = address_node.get("addr", "")
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            continue
        if scope is not None:
            scope.assert_allowed(address)

        for port_node in host.findall("ports/port"):
            state = port_node.find("state")
            if state is None or state.get("state") not in ("open", "open|filtered"):
                continue
            if port_node.get("protocol") != "tcp":
                continue
            try:
                port = int(port_node.get("portid", "0"))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            service_node = port_node.find("service")
            service = service_node if service_node is not None else {}
            service_name = service.get("name", "unknown")
            if service.get("tunnel") == "ssl" and service_name == "http":
                service_name = "ssl/http"
            services.append(
                {
                    "host": address,
                    "port": port,
                    "protocol": port_node.get("protocol", "tcp"),
                    "service": service_name,
                    "state": state.get("state", "open"),
                    "product": service.get("product", ""),
                    "version": service.get("version", ""),
                    "extrainfo": service.get("extrainfo", ""),
                }
            )
    return services


def _result(target, services, discovery, warnings, hosts=None, ports=None):
    return {
        "target": target,
        "hosts": hosts if hosts is not None else sorted({s["host"] for s in services}),
        "ports": ports if ports is not None else sorted({s["port"] for s in services}),
        "services": services,
        "discovery": discovery,
        "warnings": warnings,
    }


def _run_nmap_xml(command: list[str], timeout: int, progress_label: str):
    """Keep human-readable Nmap progress in the terminal and XML in a temp file."""
    fd, xml_name = tempfile.mkstemp(prefix="flarestrike-nmap-", suffix=".xml")
    os.close(fd)
    xml_path = Path(xml_name)
    try:
        command = list(command)
        output_index = command.index("-oX")
        command[output_index + 1] = str(xml_path)
        rc, interactive, stderr = run(
            command,
            timeout=timeout,
            live_output=True,
            progress_label=progress_label,
        )
        try:
            xml_text = xml_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            xml_text = ""
        return rc, xml_text or interactive, stderr
    finally:
        xml_path.unlink(missing_ok=True)


def _nmap_fallback(nmap: str, target_ip: str, scope, warnings: list[str]) -> dict:
    """Discovery + fingerprinting with one Nmap connect scan (no root needed)."""
    single_host = scope.network.num_addresses == 1
    if single_host:
        port_args = ["-p-"]
        discovery = "nmap-connect-all-ports"
        label = "Nmap connect scan: all TCP ports"
        console.print("[yellow]Nmap fallback: scanning all TCP ports on one host.[/yellow]")
    else:
        port_args = ["--top-ports", "1000"]
        discovery = "nmap-connect-top-1000"
        label = "Nmap connect scan: top 1000 TCP ports per host"
        warnings.append(
            "Masscan unavailable for a CIDR target: Nmap checked the top 1000 "
            "TCP ports per host, not all 65535."
        )
        console.print("[yellow]Nmap fallback: scanning the top 1000 TCP ports per host.[/yellow]")

    console.print("[dim]Nmap prints live progress every 10 seconds. Press Ctrl+C to stop.[/dim]")
    command = [
        nmap, "-Pn", "-sT", "-sV", "-T4",
        *port_args, "-v", "--stats-every", "10s",
        "-oX", "-", "--", scope.network.with_prefixlen,
    ]
    rc, nmap_xml, nmap_err = _run_nmap_xml(command, 1800, label)
    if rc != 0:
        detail = (nmap_err or nmap_xml).strip()[-1200:]
        raise RuntimeError(f"nmap failed with exit code {rc}. {detail}")

    services = parse_nmap_xml(nmap_xml, scope=scope)
    console.print(f"[green]Nmap completed: {len(services)} open service(s).[/green]")
    return _result(target_ip, services, discovery, warnings)


def scan(target_ip: str, scope) -> dict:
    """Discover ports, then fingerprint only hosts returned inside confirmed scope."""
    scope.assert_allowed(target_ip)
    nmap = find_binary("nmap")
    if not nmap:
        raise RuntimeError(
            f"Required tool not found: nmap. Install it with: {INSTALL_HINTS['nmap']}"
        )

    masscan = find_binary("masscan")
    warnings: list[str] = []

    console.rule("[bold cyan]PHASE 1 — FINGERPRINT[/bold cyan]")
    if not masscan:
        message = (
            "Masscan not found; using Nmap fallback. "
            f"Install it for faster full-port discovery: {INSTALL_HINTS['masscan']}"
        )
        warnings.append(message)
        console.print(f"[yellow]{escape(message)}[/yellow]")
        return _nmap_fallback(nmap, target_ip, scope, warnings)

    if not has_raw_socket_privileges():
        message = (
            "Masscan skipped: this process has no CAP_NET_RAW privilege. "
            "Run with sudo for Masscan, or continue with the Nmap connect fallback."
        )
        warnings.append(message)
        console.print(f"[yellow]{escape(message)}[/yellow]")
        return _nmap_fallback(nmap, target_ip, scope, warnings)

    console.print("[yellow]Masscan: discovering TCP ports at 1,000 packets/second...[/yellow]")
    rc, out, err = run(
        [
            masscan, scope.network.with_prefixlen,
            "-p1-65535", "--rate=1000", "--wait=3",
            "-oL", "-",
        ],
        timeout=900,
        live_output=True,
        progress_label="Masscan: scanning TCP ports",
    )
    if rc != 0:
        detail = (err or out).strip()[-400:]
        message = (
            f"Masscan failed with exit code {rc}; switching to Nmap connect scan. "
            f"{detail}"
        )
        warnings.append(message)
        console.print(f"[yellow]{escape(message)}[/yellow]")
        return _nmap_fallback(nmap, target_ip, scope, warnings)

    discovered = parse_masscan_list(out)
    for host in discovered:
        scope.assert_allowed(host)

    if not discovered:
        if scope.network.num_addresses <= 16:
            message = "Masscan returned no open ports; verifying with Nmap fallback."
            warnings.append(message)
            console.print(f"[yellow]{escape(message)}[/yellow]")
            return _nmap_fallback(nmap, target_ip, scope, warnings)
        console.print("[yellow]Masscan finished: no open TCP ports were returned.[/yellow]")
        return _result(target_ip, [], "masscan", warnings, hosts=[], ports=[])

    console.print(
        f"[green]Masscan discovered {sum(map(len, discovered.values()))} open port(s) "
        f"across {len(discovered)} in-scope host(s).[/green]"
    )

    services: list[dict] = []
    failures: list[str] = []
    for index, (host, host_ports) in enumerate(discovered.items(), 1):
        console.rule(f"[bold cyan]NMAP FINGERPRINT {index}/{len(discovered)}: {host}[/bold cyan]")
        command = [
            nmap, "-Pn", "-sT", "-sV", "-v", "--stats-every", "10s",
            "-p", ",".join(map(str, host_ports)),
            "-oX", "-", "--", host,
        ]
        rc, nmap_xml, nmap_err = _run_nmap_xml(
            command, 1800, f"Nmap service detection: {host}"
        )
        if rc != 0:
            detail = (nmap_err or nmap_xml).strip()[-400:]
            failures.append(f"nmap -sV failed for {host} (exit {rc}). {detail}")
            continue
        host_services = parse_nmap_xml(nmap_xml, scope=scope)
        services.extend(host_services)
        found_ports = {item["port"] for item in host_services}
        missing_ports = [port for port in host_ports if port not in found_ports]
        if missing_ports:
            message = (
                f"Nmap connect scan did not confirm Masscan port(s) "
                f"{','.join(map(str, missing_ports))} on {host}; "
                "they may be filtered or rate-limited, not proven closed."
            )
            warnings.append(message)
            console.print(f"[yellow]{escape(message)}[/yellow]")

    if failures and not services:
        raise RuntimeError("Nmap service detection failed for every host. " + " ".join(failures))
    for failure in failures:
        warnings.append(failure)
        console.print(f"[yellow]{escape(failure)}[/yellow]")

    ports = sorted({port for host_ports in discovered.values() for port in host_ports})
    console.print(f"[green]Fingerprinting completed: {len(services)} open service(s).[/green]")
    return _result(
        target_ip, services, "masscan+nmap",
        warnings, hosts=list(discovered), ports=ports,
    )
