"""Create a clearly labelled evidence placeholder for operator-supplied proof."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

console = Console()


def capture_rc_output(
    rc_file: str,
    target_ip: str,
    out_dir: str = "outputs",
) -> dict:
    """Preserve RC text and create a blank manual evidence field.

    This does not capture a Metasploit session or claim that exploitation worked.
    """
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_ip)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    evidence_path = output_dir / f"evidence_{safe_target}_{stamp}.json"

    rc_path = Path(rc_file)
    rc_text = rc_path.read_text(encoding="utf-8", errors="replace") if rc_path.is_file() else ""
    evidence = {
        "target": target_ip,
        "rc_file": str(rc_path),
        "rc_content": rc_text,
        "captured_at": stamp,
        "session_proof": "",
        "status": "placeholder_only",
        "operator_note": "No session was captured by FlareStrike. Add approved evidence manually.",
    }
    evidence_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    console.print(
        f"[yellow]Evidence placeholder created: {evidence_path}. "
        "No session proof has been collected.[/yellow]"
    )
    evidence["path"] = str(evidence_path)
    return evidence
