"""Dependency-free PDF report writer.

The PDF is intentionally generated with only the Python standard library so
FlareStrike works on Kali/NetHunter without installing reportlab.  Text is
laid out as simple, paginated report lines; the content stream is left
uncompressed, which also makes the report easy to inspect in tests.
"""

from __future__ import annotations

import json
import textwrap
from datetime import datetime, timezone
from pathlib import Path

_PAGE_WIDTH = 595
_PAGE_HEIGHT = 842
_LEFT = 48
_TOP = 792
_LINE_HEIGHT = 14
_LINES_PER_PAGE = 50
_WRAP_WIDTH = 96


def _display(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    return str(value)


def _add_wrapped(lines: list[str], text: str, *, indent: str = "") -> None:
    wrapped = textwrap.wrap(
        text,
        width=_WRAP_WIDTH - len(indent),
        break_long_words=True,
        break_on_hyphens=False,
    ) or [""]
    lines.extend(f"{indent}{line}" for line in wrapped)


def _add_items(lines: list[str], title: str, items: list) -> None:
    lines.extend(["", title, "-" * len(title)])
    if not items:
        lines.append("None recorded.")
        return
    for index, item in enumerate(items, 1):
        _add_wrapped(lines, f"{index}. {_display(item)}")


def build_report_lines(
    target_ip: str,
    fingerprint: dict,
    findings: list,
    matches: list,
    selected: list,
    rc_files: list,
    evidence_files: list | None = None,
    scope_confirmed: bool = False,
    stages: dict | None = None,
    version: str = "",
    generated_at: datetime | None = None,
) -> list[str]:
    """Build the human-readable lines rendered into the PDF."""
    now = generated_at or datetime.now(timezone.utc)
    services = fingerprint.get("services", []) if isinstance(fingerprint, dict) else []
    hosts = fingerprint.get("hosts", []) if isinstance(fingerprint, dict) else []
    ports = fingerprint.get("ports", []) if isinstance(fingerprint, dict) else []
    warnings = fingerprint.get("warnings", []) if isinstance(fingerprint, dict) else []

    lines = [
        "FlareStrike Security Assessment Report",
        "=" * 38,
        "",
        f"Tool version: {version or 'unknown'}",
        f"Generated (UTC): {now.isoformat().replace('+00:00', 'Z')}",
        f"Target: {target_ip}",
        f"Scope confirmed: {'yes' if scope_confirmed else 'no'}",
        f"Discovery: {_display(fingerprint.get('discovery', 'unknown')) if isinstance(fingerprint, dict) else 'unknown'}",
        f"Hosts discovered: {len(hosts)}",
        f"Open TCP ports: {len(ports)}",
        f"Services fingerprinted: {len(services)}",
        f"Nuclei findings: {len(findings)}",
        f"Exploit-reference candidates: {len(matches)}",
        f"Operator selections: {len(selected)}",
        "",
        "Important: zero findings does not prove the target is safe, especially",
        "when a stage was skipped or failed. Check the stage status below.",
        "FlareStrike does not execute exploits or verify a session automatically.",
    ]

    lines.extend(["", "Stage status", "------------"])
    if stages:
        for name in sorted(stages):
            _add_wrapped(lines, f"{name}: {_display(stages[name])}", indent="  ")
    else:
        lines.append("No stage status recorded.")

    _add_items(lines, "Open services", services)
    _add_items(lines, "Nuclei findings", findings)
    _add_items(lines, "Exploit-reference candidates", matches)
    _add_items(lines, "Operator selections", selected)
    _add_items(lines, "Review-only RC files", rc_files)
    _add_items(lines, "Evidence files", evidence_files or [])
    _add_items(lines, "Warnings", warnings)
    return lines


def _pdf_escape(text: str) -> str:
    # Built-in Helvetica uses WinAnsiEncoding. Replace unsupported characters
    # instead of failing report generation on scanner-provided text.
    safe = text.encode("cp1252", errors="replace").decode("cp1252")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _render_pdf(lines: list[str]) -> bytes:
    pages = [
        lines[index:index + _LINES_PER_PAGE]
        for index in range(0, max(len(lines), 1), _LINES_PER_PAGE)
    ]

    objects: list[bytes] = []

    def add_object(content: bytes) -> int:
        objects.append(content)
        return len(objects)

    # Reserve object 1 for catalog and object 2 for the page tree. Their
    # contents are filled after page/font object numbers are known.
    objects.extend([b"", b""])
    font_id = add_object(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
        b"/Encoding /WinAnsiEncoding >>"
    )
    bold_font_id = add_object(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
        b"/Encoding /WinAnsiEncoding >>"
    )

    page_ids: list[int] = []
    for page_number, page_lines in enumerate(pages, 1):
        commands = ["BT", f"{_LEFT} {_TOP} Td", f"{_LINE_HEIGHT} TL"]
        for line_index, line in enumerate(page_lines):
            font = "F2" if line_index == 0 and page_number == 1 else "F1"
            size = 16 if line_index == 0 and page_number == 1 else 10
            commands.append(f"/{font} {size} Tf")
            commands.append(f"({_pdf_escape(line)}) Tj")
            commands.append("T*")
        commands.append("ET")
        commands.extend([
            "BT",
            f"/F1 8 Tf {_LEFT} 32 Td",
            f"(FlareStrike report - page {page_number} of {len(pages)}) Tj",
            "ET",
        ])
        stream = "\n".join(commands).encode("cp1252", errors="replace")
        content_id = add_object(
            b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n"
            + stream + b"\nendstream"
        )
        page_id = add_object(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_WIDTH} {_PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 {font_id} 0 R /F2 {bold_font_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, content in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii"))
        output.extend(content)
        output.extend(b"\nendobj\n")

    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


def write_pdf_report(
    output_path: str,
    target_ip: str,
    fingerprint: dict,
    findings: list,
    matches: list,
    selected: list,
    rc_files: list,
    evidence_files: list | None = None,
    scope_confirmed: bool = False,
    stages: dict | None = None,
    version: str = "",
) -> str:
    """Write the report to the exact ``.pdf`` path supplied with ``-o``."""
    path = Path(output_path).expanduser()
    if path.suffix.lower() != ".pdf":
        raise ValueError("Output filename must end in .pdf (for example: -o report.pdf).")
    if path.exists() and path.is_dir():
        raise ValueError(f"Output path is a directory, not a PDF file: {path}")

    path.parent.mkdir(parents=True, exist_ok=True)
    lines = build_report_lines(
        target_ip,
        fingerprint,
        findings,
        matches,
        selected,
        rc_files,
        evidence_files=evidence_files,
        scope_confirmed=scope_confirmed,
        stages=stages,
        version=version,
    )
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(_render_pdf(lines))
    temporary.replace(path)
    return str(path)
