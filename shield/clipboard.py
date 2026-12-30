"""Cross-platform clipboard helpers using only the Python standard library."""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import List, Tuple


class ClipboardError(RuntimeError):
    """Raised when clipboard access fails or no backend tool is available."""


def _windows_shell() -> str:
    for candidate in ("pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    raise ClipboardError("PowerShell not found; clipboard access requires PowerShell on Windows.")


def _get_commands() -> Tuple[List[str], List[str]]:
    """Return (read_cmd, write_cmd) for the current platform."""
    if sys.platform == "win32":
        shell = _windows_shell()
        read_cmd = [
            shell,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw",
        ]
        write_cmd = [
            shell,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
            "Set-Clipboard -Value ([Console]::In.ReadToEnd())",
        ]
        return read_cmd, write_cmd

    if sys.platform == "darwin":
        if shutil.which("pbpaste") and shutil.which("pbcopy"):
            return ["pbpaste"], ["pbcopy"]
        raise ClipboardError("pbpaste/pbcopy not found on macOS.")

    # Linux / BSD fallbacks (Wayland first, then X11).
    candidates = [
        (["wl-paste", "--no-newline"], ["wl-copy"]),
        (["xclip", "-selection", "clipboard", "-o"], ["xclip", "-selection", "clipboard", "-i"]),
        (["xsel", "--clipboard", "--output"], ["xsel", "--clipboard", "--input"]),
    ]
    for read_cmd, write_cmd in candidates:
        if shutil.which(read_cmd[0]) and shutil.which(write_cmd[0]):
            return read_cmd, write_cmd

    raise ClipboardError(
        "No clipboard tool found. Install wl-clipboard (Wayland), xclip, or xsel."
    )


def read_clipboard() -> str:
    """Read UTF-8 text from the system clipboard."""
    read_cmd, _ = _get_commands()
    try:
        proc = subprocess.run(
            read_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ClipboardError(f"Failed to read clipboard: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise ClipboardError(f"Failed to read clipboard: {detail}")

    return proc.stdout


def write_clipboard(text: str) -> None:
    """Write UTF-8 text to the system clipboard."""
    _, write_cmd = _get_commands()
    try:
        proc = subprocess.run(
            write_cmd,
            input=text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ClipboardError(f"Failed to write clipboard: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise ClipboardError(f"Failed to write clipboard: {detail}")
