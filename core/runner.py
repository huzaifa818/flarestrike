"""Small, shell-free subprocess wrapper used by external security tools."""

import shutil
import subprocess
from typing import Sequence

from rich.console import Console

console = Console()


def require_binary(name: str) -> str:
    path = shutil.which(name)
    if not path:
        console.print(f"[red]Required tool not found: {name}[/red]")
        console.print(f"  Install it with your distribution package manager.")
        raise SystemExit(1)
    return path


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def run(
    cmd: Sequence[str],
    timeout: int = 1800,
    quiet: bool = False,
) -> tuple[int, str, str]:
    """Run an argument vector without a shell; return (return_code, stdout, stderr).

    Exit code 124 denotes a timeout, 126 an OS execution error, and 127 a
    missing executable. Partial output from timed-out processes is preserved.
    """
    if not cmd or any(not isinstance(part, str) for part in cmd):
        raise ValueError("cmd must be a non-empty sequence of strings")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if not quiet:
        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")

    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        return 124, _as_text(exc.stdout), _as_text(exc.stderr) or f"Timed out after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"Executable not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", f"Could not execute {cmd[0]}: {exc}"
