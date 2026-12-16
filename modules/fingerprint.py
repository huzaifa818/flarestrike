"""Authorized IPv4 port discovery and service fingerprinting.

Discovery strategy, in order:
1. masscan (all TCP ports) when installed, then per-host Nmap -sV.
2. Nmap connect scan fallback when masscan is missing or fails (common on
   mobile NetHunter, where masscan is often absent and raw sockets may be
   restricted). Single host: all ports. CIDR: top 1000 ports, and the
   report says so, so coverage is never overstated.

Only nmap is required. A missing masscan never stops the pipeline.
"""

import ipaddress
import xml.etree.ElementTree as ET
from collections import defaultdict

from core.runner import INSTALL_HINTS, find_binary, run
from rich.console import Console
from rich.markup import escape

console = Console()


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
            if state is None or state.get("state") != "open":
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
            # ElementTree elements without children can be falsey. Use an
            # explicit None check or valid Nmap service attributes disappear.
            service = service_node if service_node is not None else {}
            services.append(
                {
                    "host": address,
                    "port": port,
                    "protocol": port_node.get("protocol", "tcp"),
                    "service": service.get("name", "unknown"),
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


def _nmap_fallback(nmap: str, target_ip: str, scope, warnings: list[str]) -> dict:
    """Discovery + fingerprinting with one Nmap connect scan (no root needed)."""
    single_host = scope.network.num_addresses == 1
    if single_host:
        port_args = ["-p-"]
        discovery = "nmap-connect-all-ports"
        console.print("[yellow]Running Nmap connect scan (all TCP ports) + -sV...[/yellow]")
    else:
        port_args = ["--top-ports", "1000"]
        discovery = "nmap-connect-top-1000"
        warnings.append(
            "masscan unavailable for a CIDR target: Nmap checked the top 1000 "
            "TCP ports per host, not all 65535."
        )
        console.print("[yellow]Running Nmap connect scan (top 1000 TCP ports) + -sV...[/yellow]")

    # -sC is intentionally omitted: default NSE scripts can do more than
    # simple version detection.
    rc, nmap_xml, nmap_err = run(
        [nmap, "-Pn", "-sT", "-sV", "--open", "-T4", *port_args,
         "-oX", "-", "--", scope.network.with_prefixlen],
        timeout=1800,
    )
    if rc != 0:
        detail = (nmap_err or nmap_xml).strip()[-1200:]
        raise RuntimeError(f"nmap failed with exit code {rc}. {detail}")

    services = parse_nmap_xml(nmap_xml, scope=scope)
    console.print(f"[green]Fingerprinting completed: {len(services)} open service(s).[/green]")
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

    console.rule("[bold cyan]PHASE 1 — Fingerprint[/bold cyan]")

    if not masscan:
        message = (
            "masscan not found; using Nmap fallback instead. "
            f"For faster all-port discovery install it with: {INSTALL_HINTS['masscan']}"
        )
        warnings.append(message)
        console.print(f"[yellow]{escape(message)}[/yellow]")
        return _nmap_fallback(nmap, target_ip, scope, warnings)

    console.print("[yellow]Running masscan TCP port discovery...[/yellow]")
    rc, out, err = run(
        [masscan, scope.network.with_prefixlen, "-p1-65535",
         "--rate=1000", "--wait=3", "-oL", "-"],
        timeout=900,
    )
    if rc != 0:
        detail = (err or out).strip()[-400:]
        message = (
            f"masscan failed with exit code {rc} (raw sockets often need sudo); "
            f"using Nmap fallback instead. {detail}"
        )
        warnings.append(message)
        console.print(f"[yellow]{escape(message)}[/yellow]")
        return _nmap_fallback(nmap, target_ip, scope, warnings)

    discovered = parse_masscan_list(out)
    for host in discovered:
        scope.assert_allowed(host)

    if not discovered:
        # masscan can silently return nothing without raw-socket permission.
        # Verify with Nmap for small scopes instead of reporting a false
        # "no open ports".
        if scope.network.num_addresses <= 16:
            message = "masscan returned no open ports; verifying with Nmap fallback."
            warnings.append(message)
            console.print(f"[yellow]{escape(message)}[/yellow]")
            return _nmap_fallback(nmap, target_ip, scope, warnings)
        console.print("[yellow]No open TCP ports were returned by masscan.[/yellow]")
        return _result(target_ip, [], "masscan", warnings, hosts=[], ports=[])

    console.print(
        f"[green]Discovered {sum(map(len, discovered.values()))} open port(s) "
        f"across {len(discovered)} in-scope host(s).[/green]"
    )

    # Fingerprint each host with only its own discovered ports.
    console.print("[yellow]Running Nmap service/version detection (-sV only)...[/yellow]")
    services: list[dict] = []
    failures: list[str] = []
    for host, host_ports in discovered.items():
        rc, nmap_xml, nmap_err = run(
            [nmap, "-Pn", "-sV", "-p", ",".join(map(str, host_ports)),
             "-oX", "-", "--", host],
            timeout=1800,
        )
        if rc != 0:
            detail = (nmap_err or nmap_xml).strip()[-400:]
            failures.append(f"nmap -sV failed for {host} (exit {rc}). {detail}")
            continue
        services.extend(parse_nmap_xml(nmap_xml, scope=scope))

    if failures and not services:
        raise RuntimeError("nmap service detection failed for every host. " + " ".join(failures))
    for failure in failures:
        warnings.append(failure)
        console.print(f"[yellow]{escape(failure)}[/yellow]")

    ports = sorted({port for host_ports in discovered.values() for port in host_ports})
    console.print(f"[green]Fingerprinting completed: {len(services)} open service(s).[/green]")
    return _result(
        target_ip, services, "masscan+nmap", warnings,
        hosts=list(discovered), ports=ports,
    )
