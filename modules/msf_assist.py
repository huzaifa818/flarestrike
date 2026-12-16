"""Generate reviewable Metasploit resource files; never execute them."""

import ipaddress
import re
from pathlib import Path

from rich.console import Console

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
    safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", network.with_prefixlen)
    written: list[str] = []

    for index, match in enumerate(selected, 1):
        if match.get("source") != "metasploit":
            continue
        module = str(match.get("module", ""))
        if not _validate_module(module):
            console.print(f"[yellow]Skipped invalid module reference: {module!r}[/yellow]")
            continue
        try:
            port = int(match.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue

        rc_path = output_dir / f"flarestrike_{safe_target}_{index:02d}.rc"
        content = RC_TEMPLATE.format(target=network.with_prefixlen, module=module, port=port)
        rc_path.write_text(content, encoding="utf-8")
        written.append(str(rc_path))
        console.print(f"[green]Wrote manual-review file: {rc_path}[/green]")

    if written:
        console.print(
            "\n[bold yellow]Manual step:[/bold yellow] inspect each RC file, verify its "
            "target and options, then decide whether to run it yourself. FlareStrike "
            "does not launch msfconsole or execute an exploit.\n"
        )
    return written
