from __future__ import annotations

import re

from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Status
from vibecheck.scanners import tools

_MANIFEST_LICENSE = {
    "package.json": re.compile(r'"license"\s*:\s*"[^"]+"'),
    "Cargo.toml": re.compile(r'^\s*license(-file)?\s*=', re.MULTILINE),
    "pyproject.toml": re.compile(r'^\s*license\s*=', re.MULTILINE),
    "pom.xml": re.compile(r"<licenses>"),
}


@register("license_present")
def license_present(ctx: Context) -> Outcome:
    file = ctx.find_root_file("LICENSE", "LICENCE", "COPYING", "UNLICENSE")
    if file:
        return Outcome(Status.PASS, f"found {file.name}")
    for name, pattern in _MANIFEST_LICENSE.items():
        path = ctx.repo_path / name
        if path.is_file() and pattern.search(ctx.read(path)):
            return Outcome(Status.PASS, f"license declared in {name}")
    return Outcome(Status.FAIL, "no license file or license declaration")


@register("dependency_licenses")
def dependency_licenses(ctx: Context) -> Outcome:
    forbidden, restricted, total = tools.trivy_licenses(ctx.repo_path)
    if forbidden:
        return Outcome(Status.FAIL, f"{len(forbidden)} dependency license(s) in trivy's "
                       "'forbidden' category (e.g. AGPL, SSPL)", forbidden[:50])  # fmt: skip
    if restricted:
        return Outcome(Status.NEEDS_REVIEW, f"{len(restricted)} 'restricted' (e.g. GPL) "
                       "dependency license(s)", restricted[:50])  # fmt: skip
    if total == 0:
        return Outcome(Status.SKIPPED, "no dependency licenses could be determined "
                       "(needs lockfiles or installed packages)")  # fmt: skip
    return Outcome(Status.PASS, f"no forbidden or restricted licenses among {total} records")
