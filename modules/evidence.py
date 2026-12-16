"""Phase 6 — Evidence capture (session proof)."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

console = Console()


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name))


def capture_rc_output(rc_file: str, target_ip: str, out_dir: str = "outputs") -> dict:
    """RC file ka content preserve karke evidence skeleton banata hai.

    Operator msfconsole run karne ke baad session proof is file mein
    manually paste karta hai.
    """
    console.rule("[bold cyan]PHASE 6 — Evidence Capture[/bold cyan]")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    ev_path = out / f"evidence_{_safe(target_ip)}_{stamp}.json"
    rc_text = Path(rc_file).read_text() if Path(rc_file).exists() else ""
    ev = {
        "target": target_ip,
        "rc_file": rc_file,
        "rc_content": rc_text,
        "captured_at": stamp,
        "session_proof": "",
    }
    ev_path.write_text(json.dumps(ev, indent=2))
    ev["evidence_file"] = str(ev_path)
    console.print(
        "RC run karne ke baad msfconsole ka output is file mein paste karo:\n"
        f"  [green]{ev_path}[/green]"
    )
    return ev
