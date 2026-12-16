"""Timestamped JSON report writer."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path


def write_report(
    target_ip: str,
    fingerprint: dict,
    findings: list,
    matches: list,
    selected: list,
    rc_files: list,
    out_dir: str = "outputs",
    evidence_files: list | None = None,
    scope_confirmed: bool = False,
    stages: dict | None = None,
    version: str = "",
) -> str:
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%S%fZ")
    safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_ip)
    report = {
        "tool": "FlareStrike",
        "version": version,
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "target": target_ip,
        "scope_confirmed": bool(scope_confirmed),
        # Per-stage status: a skipped stage (missing tool) is recorded as
        # not run, so zero findings never implies a check that did not happen.
        "stages": stages or {},
        "fingerprint": fingerprint,
        "nuclei_findings": findings,
        "exploit_matches": matches,
        "operator_selected": selected,
        "rc_files_generated": rc_files,
        "evidence_files": evidence_files or [],
        "execution_status": "not_executed_by_flarestrike",
        "notes": (
            "Candidate references and RC files are for operator review. "
            "FlareStrike does not execute exploits or verify a session automatically."
        ),
    }

    path = output_dir / f"flarestrike_report_{safe_target}_{stamp}.json"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)
    return str(path)
