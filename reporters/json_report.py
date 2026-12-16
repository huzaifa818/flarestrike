"""JSON report writer."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name))


def write_report(target_ip, fingerprint, findings, matches, selected,
                 rc_files, out_dir="outputs", evidence=None) -> str:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    report = {
        "tool": "FlareStrike",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target_ip,
        "scope_confirmed": True,
        "fingerprint": fingerprint,
        "nuclei_findings": findings,
        "exploit_matches": matches,
        "operator_selected": selected,
        "rc_files_generated": rc_files,
        "evidence": evidence or {},
        "notes": "PoC-only. Exploitation manual hai; tool ruk gaya operator gate par.",
    }
    path = out / f"flarestrike_report_{_safe(target_ip)}.json"
    path.write_text(json.dumps(report, indent=2, default=str))
    return str(path)
