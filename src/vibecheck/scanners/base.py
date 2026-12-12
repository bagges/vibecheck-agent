from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path


class ScannerUnavailable(RuntimeError):
    """The scanner binary is missing or failed to run."""


# Scanners read attacker-controlled repos. They get only what they need to run, never cloud
# credentials or API tokens from our own environment.
_ENV_KEEP = {
    "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SSL_CERT_FILE",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "XDG_CACHE_HOME",
    "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC",  # Windows
}  # fmt: skip
_ENV_PREFIXES = ("TRIVY_", "SEMGREP_")
_deadline: float | None = None  # time.monotonic() value after which no scanner may run


def scanner_env() -> dict[str, str]:
    return {
        k: v for k, v in os.environ.items()
        if k.upper() in _ENV_KEEP or k.upper().startswith(_ENV_PREFIXES)
    }  # fmt: skip


def set_deadline(seconds_from_now: float | None) -> None:
    """Cap the total scanner time, e.g. to the remaining Lambda time. None removes the cap."""
    global _deadline
    _deadline = None if seconds_from_now is None else time.monotonic() + seconds_from_now


def run_scanner(
    binary: str, args: list[str], cwd: Path | None = None, timeout: int = 600,
    ok_codes: tuple[int, ...] = (0,),
) -> str:  # fmt: skip
    if shutil.which(binary) is None:
        raise ScannerUnavailable(f"'{binary}' is not installed")
    if _deadline is not None:
        timeout = min(timeout, int(_deadline - time.monotonic()))
        if timeout <= 5:
            raise ScannerUnavailable(f"'{binary}' skipped: scan time budget used up")
    try:
        proc = subprocess.run(
            [binary, *args], cwd=cwd, capture_output=True, text=True, timeout=timeout,
            check=False, env=scanner_env(),
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise ScannerUnavailable(f"'{binary}' timed out after {timeout}s") from exc
    if proc.returncode not in ok_codes:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise ScannerUnavailable(f"'{binary}' exited {proc.returncode}: {' | '.join(tail)}")
    return proc.stdout
