"""Small, shell-free subprocess wrapper used by external security tools."""

import os
import shutil
import signal
import subprocess
from typing import Optional, Sequence

from rich.console import Console
from rich.markup import escape

console = Console()

# Kali / Debian package that provides each external tool, for clear hints.
INSTALL_HINTS = {
    "masscan": "sudo apt install masscan",
    "nmap": "sudo apt install nmap",
    "nuclei": "sudo apt install nuclei",
    "searchsploit": "sudo apt install exploitdb",
    "msfconsole": "sudo apt install metasploit-framework",
    "git": "sudo apt install git",
}


def find_binary(name: str) -> Optional[str]:
    """Return the path of an external tool, or None when it is not installed."""
    return shutil.which(name)


def require_binary(name: str) -> str:
    """Return the tool path or raise RuntimeError with an install hint.

    This never raises SystemExit: callers decide whether a missing tool is
    fatal (nmap) or whether that pipeline stage can be skipped.
    """
    path = shutil.which(name)
    if not path:
        hint = INSTALL_HINTS.get(name, "install it with your package manager")
        raise RuntimeError(f"Required tool not found: {name}. Install it with: {hint}")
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
    On timeout the whole process group is killed so scanner children do not
    keep running in the background.
    """
    if not cmd or any(not isinstance(part, str) for part in cmd):
        raise ValueError("cmd must be a non-empty sequence of strings")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if not quiet:
        console.print(f"[dim]$ {escape(' '.join(cmd))}[/dim]")

    try:
        proc = subprocess.Popen(
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
    except FileNotFoundError:
        return 127, "", f"Executable not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", f"Could not execute {cmd[0]}: {exc}"

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout or "", stderr or ""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
        stdout, stderr = proc.communicate()
        return (
            124,
            _as_text(stdout),
            _as_text(stderr) or f"Timed out after {timeout}s",
        )
