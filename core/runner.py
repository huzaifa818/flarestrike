import subprocess
import shutil
from rich.console import Console

console = Console()

def require_binary(name: str) -> str:
    path = shutil.which(name)
    if not path:
        console.print(f"[red]✗ Required tool not found: {name}[/red]")
        console.print(f"  Install: apt install {name} (Kali)")
        raise SystemExit(1)
    return path

def run(cmd: list[str], timeout: int = 1800, quiet: bool = False) -> tuple[int, str, str]:
    """Run a command safely; return (rc, stdout, stderr)."""
    if not quiet:
        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"Binary not found: {cmd[0]}"