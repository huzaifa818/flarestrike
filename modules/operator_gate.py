"""Phase 4 — Operator Gate. Tool yahan RUKTA hai."""
from rich.console import Console
from rich.table import Table

console = Console()

def present_and_select(matches: list[dict]) -> list[dict]:
    console.rule("[bold yellow]PHASE 4 — OPERATOR GATE[/bold yellow]")
    if not matches:
        console.print("[red]✗ Koi exploit match nahi mila. Pipeline yahan ruk raha hai.[/red]")
        return []

    table = Table(title="Candidate Exploits — manual verification required")
    table.add_column("#", style="cyan")
    table.add_column("Source")
    table.add_column("Port")
    table.add_column("Service")
    table.add_column("Module / Path")
    table.add_column("CVE / Title")

    for i, m in enumerate(matches, 1):
        ident = m.get("module") or m.get("path") or "?"
        cve = m.get("cve") or m.get("title") or ""
        table.add_row(str(i), m["source"], str(m["port"]), m["service"], ident[:40], cve[:40])

    console.print(table)
    console.print(
        "\n[bold yellow]Ye tool khud exploit NAHI karega.[/bold yellow]\n"
        "Tumhe choose karna hai kaunsa verify karna hai.\n"
        "Numbers comma-separated do (e.g. [green]1,3[/green]), ya [red]none[/red] likho:\n"
    )
    sel = input(">>> ").strip()
    if sel.lower() in ("", "none", "n", "no"):
        return []
    selected = []
    for tok in sel.split(","):
        try:
            idx = int(tok.strip()) - 1
            if 0 <= idx < len(matches):
                selected.append(matches[idx])
        except ValueError:
            continue
    console.print(f"[green]✓ {len(selected)} exploit(s) selected for RC generation.[/green]")
    return selected