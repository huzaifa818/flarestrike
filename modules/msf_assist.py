"""Generate reviewable Metasploit resource files; never execute them."""

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.markup import escape

console = Console()
MODULE_RE = re.compile(r"^(?:exploit|auxiliary)/[A-Za-z0-9_./-]+$")

RC_TEMPLATE = """# FlareStrike generated RC — review every line before running.
# Target: {target}
# Selected module: {module}
use {module}
set RHOSTS {target}
set RPORT {port}
show options
check
"""


def _validate_module(module: str) -> bool:
    return bool(MODULE_RE.fullmatch(module)) and ".." not in module.split("/")


def _match_target(match: dict, network: ipaddress.IPv4Network) -> str | None:
    """The specific host this candidate was found on, inside the scope.

    Falls back to the scope itself only for a single-host target. A CIDR
    candidate without a host is skipped rather than pointing RHOSTS at the
    whole network.
    """
    host = match.get("host")
    if host:
        try:
            address = ipaddress.IPv4Address(str(host).strip())
        except ValueError:
            return None
        return str(address) if address in network else None
    if network.num_addresses == 1:
        return network.with_prefixlen
    return None


def generate_rc(target_ip: str, selected: list[dict], out_dir: str = "outputs") -> list[str]:
    """Write one manual-review RC file for each validated Metasploit match."""
    try:
        network = ipaddress.ip_network(target_ip, strict=False)
    except ValueError as exc:
        raise ValueError("RC target must be a valid IP address or CIDR network.") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 targets are supported by the current RC workflow.")

    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    written: list[str] = []

    for index, match in enumerate(selected, 1):
        if match.get("source") != "metasploit":
            continue
        module = str(match.get("module", ""))
        if not _validate_module(module):
            console.print(f"[yellow]Skipped invalid module reference: {escape(repr(module))}[/yellow]")
            continue
        try:
            port = int(match.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        target = _match_target(match, network)
        if target is None:
            console.print(
                "[yellow]Skipped candidate without an in-scope host address; "
                "RHOSTS is never set to a whole network.[/yellow]"
            )
            continue

        safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", target)
        rc_path = output_dir / f"flarestrike_{safe_target}_{stamp}_{index:02d}.rc"
        content = RC_TEMPLATE.format(target=target, module=module, port=port)
        rc_path.write_text(content, encoding="utf-8")
        written.append(str(rc_path))
        console.print(f"[green]Wrote manual-review file: {escape(str(rc_path))}[/green]")

    if written:
        console.print(
            "\n[bold yellow]Manual step:[/bold yellow] inspect each RC file, verify its "
            "target and options, then decide whether to run it yourself. FlareStrike "
            "does not launch msfconsole or execute an exploit.\n"
        )
    return written
