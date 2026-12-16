"""Phase 6 — Evidence capture (session proof)."""
import os
from datetime import datetime
from pathlib import Path
from rich.console import Console

console = Console()

def capture_rc_output(rc_file: str, target_ip: str) -> dict:
    """Operator RC run karne ke baad, uska console log path deta hai.
    Yahan hum sirf file existence aur content preserve karte hain."""
    console.rule("[bold cyan]PHASE 6 — Evidence Capture[/bold cyan]")
    Path("outputs").mkdir(exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    ev_path = Path("outputs") / f"evidence_{target_ip}_{stamp}.json"

    console.print(
        "RC run karne ke baad [cyan]msfconsole[/cyan] ka output copy karke is file mein paste karo:\n"
        f"  [green]{ev_path}[/green]\n"
        "Session ka proof (session id, whoami/id output) yahan save hoga."
    )

    rc_text = Path(rc_file).read_text() if Path(rc_file).exists() else ""
    ev = {
        "target": target_ip,
        "rc_file": rc_file,
        "rc_content": rc_text,
        "captured_at": stamp,
        "session_proof": "",
    }
    import json
    ev_path.write_text(json.dumps(ev, indent=2))
    console.print(f"[green]✓ Evidence skeleton ready: {ev_path}[/green]")
    return ev