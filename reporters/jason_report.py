import json
from datetime import datetime
from pathlib import Path

def write_report(target_ip: str, fingerprint: dict, findings: list, matches: list,
                 selected: list, rc_files: list, out_dir: str = "outputs") -> str:
    Path(out_dir).mkdir(exist_ok=True)
    report = {
        "tool": "FlareStrike",
        "version": "0.1.0",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "target": target_ip,
        "scope_confirmed": True,
        "fingerprint": fingerprint,
        "nuclei_findings": findings,
        "exploit_matches": matches,
        "operator_selected": selected,
        "rc_files_generated": rc_files,
        "notes": "PoC-only. Exploitation manual hai; tool ruk gaya operator gate par.",
    }
    path = Path(out_dir) / f"flarestrike_report_{target_ip}.json"
    path.write_text(json.dumps(report, indent=2, default=str))
    return str(path)