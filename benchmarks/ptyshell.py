"""Run a zsh script inside an interactive shell attached to a pseudo-terminal.

The plugin starts a watcher only in an interactive shell with zle, which needs a
terminal on standard input. The script runs with `zsh -f -i -c`, so it executes
in the interactive shell without a prompt or the user's configuration.
"""

import contextlib
import os
import pty
import select
import signal
import subprocess
import threading
from collections.abc import Generator
from pathlib import Path


def _descendants(pid: int) -> list[int]:
    found: list[int] = []
    pending = [pid]
    while pending:
        result = subprocess.run(
            ["pgrep", "-P", str(pending.pop())],
            capture_output=True,
            text=True,
            check=False,
        )
        children = [int(line) for line in result.stdout.split()]
        found += children
        pending += children
    return found


def _kill_groups(pid: int) -> None:
    """SIGKILL the process group of pid and those of its descendants."""
    groups = {pid}
    for descendant in _descendants(pid):
        with contextlib.suppress(ProcessLookupError):
            groups.add(os.getpgid(descendant))
    for group in groups:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(group, signal.SIGKILL)


def _drain(master: int, chunks: list[bytes], stop: threading.Event) -> None:
    # Unread terminal output would eventually block the shell.
    while not stop.is_set():
        ready, _, _ = select.select([master], [], [], 0.05)
        if not ready:
            continue
        try:
            data = os.read(master, 65536)
        except OSError:
            return
        if not data:
            return
        chunks.append(data)


@contextlib.contextmanager
def _terminal() -> Generator[tuple[int, list[bytes]]]:
    """Yield the slave descriptor and the list collecting terminal output."""
    master, slave = pty.openpty()
    chunks: list[bytes] = []
    stop = threading.Event()
    thread = threading.Thread(target=_drain, args=(master, chunks, stop), daemon=True)
    thread.start()
    try:
        yield slave, chunks
    finally:
        stop.set()
        thread.join()
        os.close(master)


def run_interactive(
    script: Path,
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
) -> str:
    """Source script with args in an interactive zsh; return its terminal output.

    Raises RuntimeError if the shell fails, and subprocess.TimeoutExpired if it
    runs for longer than timeout seconds. The shell's process group, and the
    group of its own that the helper gives fswatch, are killed afterwards,
    which bounds the cleanup of a failed run.
    """
    env = {"TERM": "xterm", **env}
    with _terminal() as (slave, chunks):
        try:
            child = subprocess.Popen(
                ["zsh", "-f", "-i", "-c", '. "$0" "$@"', str(script), *args],
                cwd=cwd,
                env=env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        finally:
            os.close(slave)
        try:
            child.wait(timeout=timeout)
        finally:
            # These groups contain only the benchmark shell and its descendants.
            _kill_groups(child.pid)
            child.wait()
    output = b"".join(chunks).decode(errors="replace")
    if child.returncode:
        message = f"shell failed ({child.returncode}): {output}"
        raise RuntimeError(message)
    return output


def check_clean(output: str, temp: Path) -> None:
    """Fail on plugin messages or a helper temporary directory left behind."""
    if "git-prompt-watcher:" in output:
        message = f"plugin reported: {output.strip()}"
        raise RuntimeError(message)
    leftovers = sorted(temp.glob("gpw.*"))
    if leftovers:
        message = f"helper left temporary files: {leftovers}"
        raise RuntimeError(message)
