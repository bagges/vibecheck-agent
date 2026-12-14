"""SEC-005..008: lockfiles, dependencies that do not exist, committed secret files, CI hardening."""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.core.paths import is_non_production
from vibecheck.netsafe import open_https

MAX_LOOKUPS = 150

# --------------------------------------------------------------------------- lockfiles

NODE_LOCKS = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
              "npm-shrinkwrap.json"]  # fmt: skip
PY_LOCKS = ["poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock"]


def _lock_in_ancestors(ctx: Context, directory: Path, names: list[str]) -> bool:
    """Workspaces keep the lockfile at the root, so look upwards until the repo root."""
    root = ctx.repo_path
    for d in [directory, *directory.parents]:
        if any((d / n).is_file() for n in names):
            return True
        if d == root:
            break
    return False


def _unpinned_requirements(text: str) -> list[str]:
    bad = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http", "git+", ".")) or "--hash" in line:
            continue
        if "==" not in line and "@" not in line:
            bad.append(line)
    return bad


@register("lockfiles")
def lockfiles(ctx: Context) -> Outcome:
    findings: list[Finding] = []
    for path in ctx.tracked_files():
        rel, d, name = str(path.relative_to(ctx.repo_path)), path.parent, path.name

        def miss(what: str, rel=rel) -> None:
            findings.append(Finding(title=what, severity=Severity.MEDIUM, location=rel))

        if name == "package.json":
            try:
                pkg = json.loads(ctx.read(path))
            except ValueError:
                continue
            has_deps = pkg.get("dependencies") or pkg.get("devDependencies")
            if has_deps and not _lock_in_ancestors(ctx, d, NODE_LOCKS):
                miss("package.json has dependencies but no lockfile")
        elif name == "Cargo.toml" and "[dependencies]" in ctx.read(path):
            if not _lock_in_ancestors(ctx, d, ["Cargo.lock"]):
                miss("Cargo.toml has dependencies but no Cargo.lock")
        elif name == "go.mod" and re.search(r"^\s*require\b", ctx.read(path), re.MULTILINE):
            if not _lock_in_ancestors(ctx, d, ["go.sum"]):
                miss("go.mod has requirements but no go.sum")
        elif name == "requirements.txt":
            unpinned = _unpinned_requirements(ctx.read(path))
            if unpinned and not _lock_in_ancestors(ctx, d, PY_LOCKS):
                miss(f"{len(unpinned)} unpinned requirement(s), e.g. '{unpinned[0]}'")
        elif name == "pyproject.toml" and re.search(r"^\s*dependencies\s*=", ctx.read(path), re.MULTILINE):
            has_req = any((d / n).is_file() for n in ("requirements.txt", "requirements.lock"))
            if not has_req and not _lock_in_ancestors(ctx, d, PY_LOCKS):
                miss("pyproject.toml has dependencies but no lockfile (poetry/uv/pdm)")
    if findings:
        return Outcome(Status.FAIL, f"{len(findings)} manifest(s) without pinned versions",
                       findings[:50])  # fmt: skip
    return Outcome(Status.PASS, "dependency versions are locked (or no manifests found)")


# ---------------------------------------------------------------- dependencies exist

_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _python_names(path: Path, text: str) -> set[str]:
    names: set[str] = set()
    if path.name.startswith("requirements") or path.suffix == ".txt":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line and not line.startswith(("-", ".", "http", "git+")) and (m := _NAME.match(line)):
                names.add(m.group(1))
        return names
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return names
    project = data.get("project", {})
    reqs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        reqs += group
    for group in data.get("dependency-groups", {}).values():
        reqs += [r for r in group if isinstance(r, str)]
    names |= {m.group(1) for r in reqs if (m := _NAME.match(r))}
    poetry = data.get("tool", {}).get("poetry", {})
    for key in ("dependencies", "dev-dependencies"):
        names |= {n for n in poetry.get(key, {}) if n.lower() != "python"}
    return names


def _node_names(text: str) -> set[str]:
    try:
        pkg = json.loads(text)
    except ValueError:
        return set()
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (pkg.get(key) or {}).items():
            if name.startswith("@"):  # scoped packages are often private; not checked
                continue
            if isinstance(spec, str) and re.match(r"^(file|link|workspace|git|http|npm:|github:)", spec):
                continue
            names.add(name)
    return names


def _rust_names(text: str) -> set[str]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set()
    names: set[str] = set()
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in (data.get(key) or {}).items():
            if isinstance(spec, dict):
                if {"path", "git", "workspace"} & spec.keys():
                    continue
                name = spec.get("package", name)
            names.add(name)
    return names


def registry_exists(ecosystem: str, name: str) -> bool | None:
    """True/False if the public registry knows the package, None if it could not be determined."""
    quoted = urllib.parse.quote(name, safe="")
    url = {
        "pypi": f"https://pypi.org/pypi/{quoted}/json",
        "npm": f"https://registry.npmjs.org/{quoted}",
        "crates": f"https://crates.io/api/v1/crates/{quoted}",
    }[ecosystem]
    req = urllib.request.Request(url, headers={"User-Agent": "vibecheck (dependency existence)"})
    try:
        with open_https(req, 15):
            return True
    except urllib.error.HTTPError as exc:
        return False if exc.code == 404 else None
    except (urllib.error.URLError, TimeoutError):
        return None


@register("dependencies_exist")
def dependencies_exist(ctx: Context) -> Outcome:
    wanted: dict[tuple[str, str], str] = {}  # (ecosystem, name) -> manifest
    for path in ctx.tracked_files():
        rel = str(path.relative_to(ctx.repo_path))
        text = ctx.read(path, 300_000) if path.suffix in {".txt", ".toml", ".json"} else ""
        if path.name == "package.json":
            wanted.update({("npm", n): rel for n in _node_names(text)})
        elif path.name == "Cargo.toml":
            wanted.update({("crates", n): rel for n in _rust_names(text)})
        elif path.name == "pyproject.toml" or re.match(r"requirements.*\.txt$", path.name):
            wanted.update({("pypi", n): rel for n in _python_names(path, text)})
    if not wanted:
        return Outcome(Status.NOT_APPLICABLE, "no PyPI, npm or crates.io dependencies declared")

    items = sorted(wanted)[:MAX_LOOKUPS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda it: registry_exists(*it), items))
    missing = [it for it, ok in zip(items, answers, strict=True) if ok is False]
    unknown = sum(1 for ok in answers if ok is None)

    if missing:
        findings = [
            Finding(
                title=f"{eco} package '{name}' does not exist in the public registry",
                severity=Severity.MEDIUM,
                location=wanted[(eco, name)],
                detail="Possibly hallucinated by an AI assistant (a squattable name) or a private "
                "package. Verify manually.",
            )
            for eco, name in missing
        ]
        return Outcome(Status.FAIL, f"{len(missing)} dependency name(s) not found", findings)
    if unknown == len(items):
        return Outcome(Status.ERROR, "registries unreachable, nothing could be verified")
    note = f" ({unknown} lookups inconclusive)" if unknown else ""
    skipped = f", first {MAX_LOOKUPS} checked" if len(wanted) > MAX_LOOKUPS else ""
    return Outcome(Status.PASS, f"{len(items)} dependencies exist in public registries{note}{skipped}")


# ------------------------------------------------------------- committed secret files

SENSITIVE_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa",
    "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", "service-account*.json",
    "*.tfstate", "*.tfstate.backup", ".pypirc", ".netrc", "secrets.yml", "secrets.yaml",
]  # fmt: skip
SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".pub")


@register("sensitive_files")
def sensitive_files(ctx: Context) -> Outcome:
    findings = []
    for path in ctx.tracked_files():
        name = path.name
        if name.endswith(SAFE_SUFFIXES):
            continue
        if any(fnmatch.fnmatch(name, pat) for pat in SENSITIVE_PATTERNS):
            rel = path.relative_to(ctx.repo_path).as_posix()
            test_data = is_non_production(rel)
            findings.append(
                Finding(
                    title=f"Sensitive file committed: {name}",
                    severity=Severity.LOW if test_data else Severity.HIGH,
                    location=rel,
                    detail="test or example data, check it holds no real secret" if test_data
                    else None,
                )
            )
    real = [f for f in findings if f.severity == Severity.HIGH]
    if real:
        ordered = real + [f for f in findings if f.severity != Severity.HIGH]
        return Outcome(Status.FAIL, f"{len(real)} sensitive file(s) in the repository",
                       ordered[:50])  # fmt: skip
    if findings:
        return Outcome(
            Status.NEEDS_REVIEW,
            f"{len(findings)} key or env file(s), all in test, fixture or example folders",
            findings[:50],
        )
    return Outcome(Status.PASS, "no env, key or credential files committed")


# ------------------------------------------------------------ GitHub Actions hardening

USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.MULTILINE)
SHA = re.compile(r"@[0-9a-f]{40}$")
FIRST_PARTY = ("actions/", "github/", "./", "docker://")


@register("actions_hardening")
def actions_hardening(ctx: Context) -> Outcome:
    wf_dir = ctx.repo_path / ".github" / "workflows"
    files = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.is_dir() else []
    if not files:
        return Outcome(Status.NOT_APPLICABLE, "no GitHub Actions workflows")
    findings: list[Finding] = []
    for path in files:
        rel, text = str(path.relative_to(ctx.repo_path)), ctx.read(path)
        for ref in sorted(set(USES.findall(text))):
            if not ref.startswith(FIRST_PARTY) and not SHA.search(ref):
                findings.append(Finding(
                    title=f"Third-party action not pinned to a commit SHA: {ref}",
                    severity=Severity.MEDIUM, location=rel,
                ))  # fmt: skip
        if re.search(r"\bpull_request_target\b", text):
            findings.append(Finding(
                title="Uses pull_request_target: never check out or run untrusted PR code with it",
                severity=Severity.HIGH, location=rel,
            ))  # fmt: skip
        if not re.search(r"^permissions\s*:", text, re.MULTILINE):
            findings.append(Finding(
                title="No top-level `permissions:` block (token defaults may be too broad)",
                severity=Severity.LOW, location=rel,
            ))  # fmt: skip
    if findings:
        return Outcome(Status.NEEDS_REVIEW, f"{len(findings)} workflow hardening issue(s)", findings)
    return Outcome(Status.PASS, f"{len(files)} workflow(s) pinned, with permissions set")
