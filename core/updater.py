"""Self-update for FlareStrike: `python3 flarestrike.py --update` (or `update`).

Git checkout: local changes are stashed first (recoverable backup), then
`git pull --ff-only` syncs the latest main branch.
Plain folder (ZIP download): the latest main archive is downloaded from
GitHub, differing local files are backed up, then new files are copied in.
User data (outputs/, venvs, .git) is never touched.
"""

import io
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.request import Request, urlopen

from rich.console import Console
from rich.markup import escape

from core.runner import find_binary, run

console = Console()
ARCHIVE_URL = "https://codeload.github.com/huzaifa818/flarestrike/zip/refs/heads/main"
SKIP_PARTS = {".git", "outputs", "venv", ".venv", "__pycache__"}


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _git_update(root: Path) -> int:
    git = find_binary("git")
    if not git:
        console.print("[red]git not found. Install it with: sudo apt install git[/red]")
        return 1

    rc, status, _ = run([git, "-C", str(root), "status", "--porcelain"], quiet=True)
    if rc == 0 and status.strip():
        console.print("[yellow]Local changes found; stashing them as a backup first...[/yellow]")
        rc, out, err = run(
            [git, "-C", str(root), "stash", "push", "--include-untracked",
             "-m", "flarestrike-update-backup"],
            quiet=True,
        )
        if rc != 0:
            console.print(f"[red]Could not stash local changes: {escape((err or out).strip())}[/red]")
            return 1
        console.print("[dim]Backup saved in git stash (recover with: git stash pop)[/dim]")

    console.print("[yellow]Pulling latest FlareStrike from GitHub...[/yellow]")
    rc, out, err = run([git, "-C", str(root), "pull", "--ff-only"], timeout=300, quiet=True)
    detail = (out or err).strip()
    if rc != 0:
        console.print(f"[red]Update failed: {escape(detail[-800:])}[/red]")
        return 1
    if "Already up to date" in detail:
        console.print("[green]FlareStrike is already up to date.[/green]")
    else:
        console.print("[green]FlareStrike updated to the latest version.[/green]")
        if detail:
            console.print(f"[dim]{escape(detail[-800:])}[/dim]")
    console.print("[dim]If requirements changed, run: pip install -r requirements.txt[/dim]")
    return 0


def _archive_update(root: Path, opener=None) -> int:
    console.print("[yellow]Downloading latest FlareStrike from GitHub...[/yellow]")
    try:
        request = Request(ARCHIVE_URL, headers={"User-Agent": "FlareStrike-updater"})
        open_fn = opener or (lambda req: urlopen(req, timeout=60))
        with open_fn(request) as response:
            payload = response.read()
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except Exception as exc:  # network / bad archive: report, change nothing
        console.print(f"[red]Update download failed: {escape(str(exc))}[/red]")
        return 1

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = root / f".flarestrike-backup-{stamp}"
    updated = 0
    for member in archive.infolist():
        parts = [part for part in member.filename.split("/") if part not in ("", ".")]
        if len(parts) < 2 or member.is_dir():
            continue
        relative_parts = parts[1:]  # strip the archive top folder
        if any(part in SKIP_PARTS for part in relative_parts) or ".." in relative_parts:
            continue
        relative = Path(*relative_parts)
        destination = root / relative
        data = archive.read(member)
        if destination.is_file() and destination.read_bytes() == data:
            continue
        if destination.is_file():
            backup_path = backup_dir / relative
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_path.write_bytes(destination.read_bytes())
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        updated += 1

    if updated == 0:
        console.print("[green]FlareStrike is already up to date.[/green]")
    else:
        console.print(f"[green]FlareStrike updated ({updated} file(s) changed).[/green]")
        if backup_dir.exists():
            console.print(f"[dim]Previous files backed up in: {escape(str(backup_dir))}[/dim]")
    console.print("[dim]If requirements changed, run: pip install -r requirements.txt[/dim]")
    return 0


def update(root: Optional[Path] = None, opener=None) -> int:
    """Update FlareStrike in place. Returns a process exit code."""
    root = Path(root) if root is not None else _repo_root()
    if not (root / "flarestrike.py").is_file():
        console.print(f"[red]FlareStrike folder not found at: {escape(str(root))}[/red]")
        return 1
    if (root / ".git").exists():
        return _git_update(root)
    return _archive_update(root, opener=opener)
