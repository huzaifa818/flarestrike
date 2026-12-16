"""Interactive operator review gate for candidate references."""

from rich.console import Console
from rich.markup import escape
from rich.table import Table

console = Console()


def present_and_select(matches: list[dict], input_fn=None) -> list[dict]:
    console.rule("[bold yellow]PHASE 4 — OPERATOR GATE[/bold yellow]")
    if not matches:
        console.print("[yellow]No candidate matches. Pipeline will continue without RC files.[/yellow]")
        return []

    table = Table(title="Candidate Exploits — manual verification required")
    for column in ("#", "Source", "Host", "Port", "Service", "Module / Path", "CVE / Title"):
        table.add_column(column)

    for index, match in enumerate(matches, 1):
        ident = match.get("module") or match.get("path") or "?"
        label = match.get("cve") or match.get("title") or ""
        # Escape target-derived text: brackets in titles must not be parsed
        # as Rich markup (that used to crash the gate).
        table.add_row(
            str(index),
            escape(str(match.get("source", ""))),
            escape(str(match.get("host") or "-")),
            str(match.get("port", "")),
            escape(str(match.get("service", ""))),
            escape(str(ident)[:45]),
            escape(str(label)[:45]),
        )
    console.print(table)
    console.print(
        "\nNo exploit is run by FlareStrike. Select candidate numbers separated by commas, "
        "or type 'none' to skip RC generation."
    )

    read = input_fn or input
    try:
        answer = read(">>> ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        console.print("[yellow]No selection received; skipping RC generation.[/yellow]")
        return []
    if answer in ("", "none", "n", "no"):
        return []

    selected_indices: list[int] = []
    for token in answer.split(","):
        try:
            index = int(token.strip())
        except ValueError:
            continue
        if 1 <= index <= len(matches) and index not in selected_indices:
            selected_indices.append(index)

    selected = [matches[index - 1] for index in selected_indices]
    console.print(f"[green]Selected {len(selected)} candidate(s) for manual review.[/green]")
    return selected
