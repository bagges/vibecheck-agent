from __future__ import annotations

import re
import time

from vibecheck.checks.derive import BOTS, find_owner, manifest_hint
from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status

STALE_DAYS = 365


@register("codeowners")
def codeowners(ctx: Context) -> Outcome:
    for rel in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        path = ctx.repo_path / rel
        if path.is_file():
            rules = [
                line for line in ctx.read(path).splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]  # fmt: skip
            if rules:
                return Outcome(Status.PASS, f"{rel} defines {len(rules)} rule(s)")
            return Outcome(Status.FAIL, f"{rel} exists but contains no rules")
    return Outcome(Status.FAIL, "no CODEOWNERS file")


@register("owner_declared")
def owner_declared(ctx: Context) -> Outcome:
    owner = find_owner(ctx)
    if owner and owner.strong:
        return Outcome(Status.PASS, f"owner: {owner.name} (from {owner.source})")
    hint = Finding(
        title="Name an accountable owner", severity=Severity.LOW,
        detail=manifest_hint(owner=None), rule_id="hint",
    )  # fmt: skip
    if owner:
        # A repo must not lose points for having no .vibecheck.yaml: the account that hosts it
        # is its owner until someone names a team. The finding only suggests being explicit.
        return Outcome(
            Status.PASS,
            f"owner: {owner.name} (from {owner.source}); no CODEOWNERS entry, package author or "
            "README owner line names a team",
            [hint],
        )
    return Outcome(
        Status.FAIL,
        "no owner found: no manifest.owner, CODEOWNERS entry, package author or README owner line",
        [hint],
    )


@register("recent_activity")
def recent_activity(ctx: Context) -> Outcome:
    out = ctx.git("log", "-1", "--format=%ct")
    if not out or not out.strip().isdigit():
        return Outcome(Status.SKIPPED, "no git history available")
    age_days = int((time.time() - int(out.strip())) / 86400)
    if age_days > STALE_DAYS:
        return Outcome(Status.FAIL, f"last commit {age_days} days ago (limit {STALE_DAYS})")
    return Outcome(Status.PASS, f"last commit {age_days} days ago")


@register("contributors")
def contributors(ctx: Context) -> Outcome:
    # `git log`, not `git shortlog`: shortlog reads stdin instead of the history when stdin is
    # not a terminal, which made every repository look like a one-person project on AWS Lambda.
    out = ctx.git("log", "--format=%aN <%aE>")
    if out is None:
        return Outcome(Status.SKIPPED, "no git history available")
    humans = sorted({ln for ln in out.splitlines() if ln.strip() and not BOTS.search(ln)})
    if len(humans) < 2:
        return Outcome(
            Status.NEEDS_REVIEW,
            f"{len(humans)} human contributor(s) in the available history (bus factor)",
        )
    return Outcome(Status.PASS, f"{len(humans)} human contributors")


@register("branch_protection")
def branch_protection(ctx: Context) -> Outcome:
    gh = ctx.github
    if gh is None or gh.branch_protected is None:
        return Outcome(Status.SKIPPED, "no GitHub metadata available")
    if gh.branch_protected:
        return Outcome(Status.PASS, f"default branch '{gh.default_branch}' is protected")
    return Outcome(Status.FAIL, f"default branch '{gh.default_branch}' is not protected")


AUTOMATION_FILES = [
    ".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", "renovate.json5",
    ".renovaterc", ".renovaterc.json", ".github/renovate.json", ".github/renovate.json5",
]  # fmt: skip
CI_FILES = [
    ".gitlab-ci.yml", "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml",
    "buildspec.yml", ".travis.yml", "bitbucket-pipelines.yml",
]  # fmt: skip


@register("dependency_automation")
def dependency_automation(ctx: Context) -> Outcome:
    for rel in AUTOMATION_FILES:
        if (ctx.repo_path / rel).is_file():
            return Outcome(Status.PASS, f"found {rel}")
    return Outcome(Status.FAIL, "no Dependabot or Renovate configuration")


@register("ci_present")
def ci_present(ctx: Context) -> Outcome:
    wf = ctx.repo_path / ".github" / "workflows"
    if wf.is_dir() and (any(wf.glob("*.yml")) or any(wf.glob("*.yaml"))):
        return Outcome(Status.PASS, "GitHub Actions workflows present")
    for rel in CI_FILES:
        if (ctx.repo_path / rel).is_file():
            return Outcome(Status.PASS, f"found {rel}")
    return Outcome(Status.FAIL, "no CI configuration found")


TEST_FILE = re.compile(
    r"(^test_.*\.py$|_test\.(py|go)$|\.(test|spec)\.(ts|tsx|js|jsx|mjs)$|"
    r"(Test|Tests|IT)\.(java|kt)$|^Test.*\.(java|kt)$)"
)
TEST_DIRS = {"tests", "test", "__tests__", "spec"}


@register("tests_present")
def tests_present(ctx: Context) -> Outcome:
    count = 0
    for path in ctx.tracked_files():
        rel = path.relative_to(ctx.repo_path)
        in_test_dir = bool(TEST_DIRS & set(rel.parts[:-1])) and path.suffix in {
            ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".java", ".kt", ".rs",
        }  # fmt: skip
        rust_inline = path.suffix == ".rs" and "#[test]" in ctx.read(path, 200_000)
        if TEST_FILE.search(path.name) or in_test_dir or rust_inline:
            count += 1
    if count == 0:
        return Outcome(Status.FAIL, "no test files found")
    return Outcome(Status.PASS, f"{count} test file(s) found (existence only, not quality)")


@register("not_archived")
def not_archived(ctx: Context) -> Outcome:
    gh = ctx.github
    if gh is None or gh.archived is None:
        return Outcome(Status.SKIPPED, "no GitHub metadata available")
    if gh.archived:
        return Outcome(Status.FAIL, "repository is archived (read-only, no fixes possible)")
    return Outcome(Status.PASS, "repository is not archived")
