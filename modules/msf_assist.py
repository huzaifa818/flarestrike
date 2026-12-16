"""Phase 5 — Metasploit RC generation. Tum khud msfconsole chalao."""
import os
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

def generate_rc(target_ip: str, selected: list[dict], out_dir: str = "outputs") -> list[str]:
    console.rule("[bold cyan]PHASE 5 — MSF RC Assist[/bold cyan]")
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    written = []

    for i, m in enumerate(selected, 1):
        if m.get("source") != "metasploit":
            console.print(f"[dim]Skip (not an MSF module): {m.get('source')}[/dim]")
            continue
        rc_path = Path(out_dir) / f"flarestrike_{i:02d}.rc"
        rc_content = RC_TEMPLATE.format(
            target=target_ip,
            module=m["module"],
            port=m["port"],
        )
        rc_path.write_text(rc_content)
        written.append(str(rc_path))
        console.print(f"[green]✓ Wrote {rc_path}[/green]")

    if written:
        console.print(
            "\n[bold yellow]NEXT STEP (manual):[/bold yellow]\n"
            "  msfconsole -r " + "   (ya ek-ek)\n"
            "  Har option (LHOST/LPORT/RHOST) review karke set karo.\n"
            "  `check` pehle chalao — `exploit` sirf jab `check` confirm kare.\n"
        )
    return written