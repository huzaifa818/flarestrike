"""Authorized IPv4 port discovery and service fingerprinting."""

import ipaddress
import xml.etree.ElementTree as ET
from collections import defaultdict

from core.runner import require_binary, run
from rich.console import Console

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
            service_node = port_node.find("service")
            # ElementTree elements without children can be falsey. Use an
            # explicit None check or valid Nmap service attributes disappear.
            service = service_node if service_node is not None else {}
            services.append(
                {
                    "host": address,
                    "port": int(port_node.get("portid", "0")),
                    "protocol": port_node.get("protocol", "tcp"),
                    "service": service.get("name", "unknown"),
                    "product": service.get("product", ""),
                    "version": service.get("version", ""),
                    "extrainfo": service.get("extrainfo", ""),
                }
            )
    return services


def scan(target_ip: str, scope) -> dict:
    """Discover ports, then fingerprint only hosts returned inside confirmed scope."""
    scope.assert_allowed(target_ip)
    require_binary("masscan")
    require_binary("nmap")

    console.rule("[bold cyan]PHASE 1 — Fingerprint[/bold cyan]")
    console.print("[yellow]Running masscan TCP port discovery...[/yellow]")
    rc, out, err = run(
        ["masscan", target_ip, "-p1-65535", "--rate=1000", "-oL", "-"],
        timeout=900,
    )
    if rc != 0:
        detail = (err or out).strip()[-1200:]
        raise RuntimeError(f"masscan failed with exit code {rc}. {detail}")

    discovered = parse_masscan_list(out)
    for host in discovered:
        scope.assert_allowed(host)

    if not discovered:
        console.print("[yellow]No open TCP ports were returned by masscan.[/yellow]")
        return {"target": target_ip, "hosts": [], "ports": [], "services": []}

    ports = sorted({port for host_ports in discovered.values() for port in host_ports})
    hosts = list(discovered)
    console.print(
        f"[green]Discovered {sum(map(len, discovered.values()))} open port(s) "
        f"across {len(hosts)} in-scope host(s).[/green]"
    )

    # -sC is intentionally omitted: default NSE scripts can do more than
    # simple version detection. Nmap receives explicit discovered hosts only.
    console.print("[yellow]Running Nmap service/version detection (-sV only)...[/yellow]")
    rc, nmap_xml, nmap_err = run(
        [
            "nmap", "-Pn", "-sV", "-p", ",".join(map(str, ports)),
            "-oX", "-", "--", *hosts,
        ],
        timeout=1800,
    )
    if rc != 0:
        detail = (nmap_err or nmap_xml).strip()[-1200:]
        raise RuntimeError(f"nmap failed with exit code {rc}. {detail}")

    services = parse_nmap_xml(nmap_xml, scope=scope)
    console.print(f"[green]Fingerprinting completed: {len(services)} open service(s).[/green]")
    return {
        "target": target_ip,
        "hosts": hosts,
        "ports": ports,
        "services": services,
    }
