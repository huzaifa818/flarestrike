"""Phase 1 — masscan (fast) + nmap -sV -sC (deep)."""
import xml.etree.ElementTree as ET
from core.runner import require_binary, run
from rich.console import Console

console = Console()

def scan(target_ip: str, scope) -> dict:
    scope.assert_allowed(target_ip)
    require_binary("masscan")
    require_binary("nmap")

    console.rule("[bold cyan]PHASE 1 — Fingerprint[/bold cyan]")

    # 1a. Fast port discovery with masscan
    console.print("[yellow]▸ masscan — port discovery[/yellow]")
    rc, out, err = run(
        ["masscan", target_ip, "-p1-65535", "--rate=1000", "-oL", "-"],
        timeout=900,
    )
    open_ports = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "open":
            open_ports.append(parts[3])
    if not open_ports:
        console.print("[red]✗ No open ports found.[/red]")
        return {"target": target_ip, "ports": [], "services": []}
    console.print(f"[green]✓ {len(open_ports)} open ports: {','.join(open_ports[:20])}{'...' if len(open_ports)>20 else ''}[/green]")

    # 1b. Deep version/script scan with nmap
    console.print("[yellow]▸ nmap -sV -sC — service/version enumeration[/yellow]")
    rc, out, err = run(
        ["nmap", "-sV", "-sC", "-p", ",".join(open_ports), "-oX", "-", target_ip],
        timeout=1800,
    )
    services = parse_nmap_xml(out)
    console.print(f"[green]✓ {len(services)} services fingerprinted.[/green]")
    return {"target": target_ip, "ports": open_ports, "services": services}

def parse_nmap_xml(xml_text: str) -> list[dict]:
    services = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return services
    for host in root.findall("host"):
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service") or {}
            services.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": svc.get("name", "unknown"),
                "product": svc.get("product", ""),
                "version": svc.get("version", ""),
                "extrainfo": svc.get("extrainfo", ""),
            })
    return services