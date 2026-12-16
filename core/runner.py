"""Shell-free subprocess runner with optional live terminal output."""

import os
import shutil
import signal
import subprocess
import threading
from typing import Optional, Sequence

from rich.console import Console
from rich.markup import escape
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

console = Console()

INSTALL_HINTS = {
    "masscan": "sudo apt install masscan",
    "nmap": "sudo apt install nmap",
    "nuclei": "sudo apt install nuclei",
    "searchsploit": "sudo apt install exploitdb",
    "msfconsole": "sudo apt install metasploit-framework",
    "git": "sudo apt install git",
}


def find_binary(name: str) -> Optional[str]:
    return shutil.which(name)


def require_binary(name: str) -> str:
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


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Stop the scanner and any child processes it started."""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_streamed(
    proc: subprocess.Popen,
    timeout: int,
    progress_label: str,
    show_output: bool,
) -> tuple[int, str, str]:
    """Drain both pipes while showing a spinner and optionally echoing each line."""
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        refresh_per_second=8,
    ) as progress:
        task = progress.add_task(progress_label, total=None)

        def drain(pipe, destination: list[str], style: str) -> None:
            try:
                for chunk in iter(pipe.readline, ""):
                    if not chunk:
                        break
                    destination.append(chunk)
                    visible = chunk.rstrip("\r\n")
                    if show_output and visible:
                        progress.console.print(escape(visible), style=style)
            except (OSError, ValueError):
                pass

        stdout_thread = threading.Thread(
            target=drain, args=(proc.stdout, stdout_chunks, "green"), daemon=True
        )
        stderr_thread = threading.Thread(
            target=drain, args=(proc.stderr, stderr_chunks, "yellow"), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()

        timed_out = False
        interrupted = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            progress.update(task, description="Time limit reached. Stopping process...")
            _kill_process_group(proc)
            proc.wait()
        except KeyboardInterrupt:
            interrupted = True
            progress.update(task, description="Interrupted. Stopping scanner process...")
            _kill_process_group(proc)
            proc.wait()

        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        progress.update(
            task,
            description=(
                "Command interrupted" if interrupted
                else "Command timed out" if timed_out
                else "Command finished"
            ),
        )

    if interrupted:
        raise KeyboardInterrupt

    stdout = "".join(stdout_chunks)
    stderr = "".join(stderr_chunks)
    if timed_out:
        return 124, stdout, stderr or f"Timed out after {timeout}s"
    return int(proc.returncode or 0), stdout, stderr


def run(
    cmd: Sequence[str],
    timeout: int = 1800,
    quiet: bool = False,
    live_output: bool = False,
    progress_label: str = "Running external tool...",
    show_output: bool = True,
) -> tuple[int, str, str]:
    """Run a shell-free argument vector and capture output.

    With live_output=True, a Rich spinner and elapsed timer stay visible until
    the command exits. Set show_output=False for machine-readable output such
    as JSON/XML that must be parsed rather than printed into the terminal.

    Ctrl+C kills the complete subprocess group before it is re-raised.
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
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
    except FileNotFoundError:
        return 127, "", f"Executable not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", f"Could not execute {cmd[0]}: {exc}"

    if live_output:
        return _run_streamed(proc, timeout, progress_label, show_output)

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout or "", stderr or ""
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc)
        stdout, stderr = proc.communicate()
        return (
            124,
            _as_text(stdout) or _as_text(exc.stdout),
            _as_text(stderr) or _as_text(exc.stderr) or f"Timed out after {timeout}s",
        )
    except KeyboardInterrupt:
        _kill_process_group(proc)
        proc.communicate()
        raise
