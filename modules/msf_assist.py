"""Phase 5 — Metasploit RC generation. Tum khud msfconsole chalao."""
import ipaddress
import re
from pathlib import Path

from rich.console import Console

console = Console()

RC_TEMPLATE = """# FlareStrike generated RC — review before running
# Target: {target}
# Selected module: {module}
use {module}
set RHOSTS {target}
set RPORT {port}
show options
check
"""

_MODULE_RE = re.compile(r"^(exploit|auxiliary)/[A-Za-z0-9_./-]+$")


def generate_rc(target_ip: str, selected: list, out_dir: str = "outputs") -> list:
    console.rule("[bold cyan]PHASE 5 — MSF RC Assist[/bold cyan]")
    ipaddress.ip_address(target_ip)  # invalid target par RC nahi banega
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    written = []
    for i, m in enumerate(selected, 1):
        if m.get("source") != "metasploit":
            console.print(f"[dim]Skip (not an MSF module): {m.get('source')}[/dim]")
            continue
        module = str(m.get("module", ""))
        if not _MODULE_RE.match(module) or ".." in module:
            console.print(f"[red]✗ Invalid module name, skip: {module}[/red]")
            continue
        port = int(m["port"])
        if not 1 <= port <= 65535:
            continue
        rc_path = Path(out_dir) / f"flarestrike_{i:02d}.rc"
        rc_path.write_text(RC_TEMPLATE.format(target=target_ip, module=module, port=port))
        written.append(str(rc_path))
        console.print(f"[green]✓ Wrote {rc_path}[/green]")
    if written:
        console.print(
            "\n[bold yellow]NEXT STEP (manual):[/bold yellow]\n"
            "  msfconsole -r <rc-file>\n"
            "  Har option (LHOST/LPORT/RHOST) review karke set karo.\n"
            "  `check` pehle chalao — `exploit` sirf jab `check` confirm kare.\n"
        )
    return written
