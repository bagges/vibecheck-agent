from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class ScannerUnavailable(RuntimeError):
    """The scanner binary is missing or failed to run."""


def run_scanner(
    binary: str, args: list[str], cwd: Path | None = None, timeout: int = 600,
    ok_codes: tuple[int, ...] = (0,),
) -> str:  # fmt: skip
    if shutil.which(binary) is None:
        raise ScannerUnavailable(f"'{binary}' is not installed")
    try:
        proc = subprocess.run(
            [binary, *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerUnavailable(f"'{binary}' timed out after {timeout}s") from exc
    if proc.returncode not in ok_codes:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise ScannerUnavailable(f"'{binary}' exited {proc.returncode}: {' | '.join(tail)}")
    return proc.stdout
