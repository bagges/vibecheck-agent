"""The scan use case. Used by the CLI and the AgentCore entrypoint."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path

from vibecheck import __version__, github
from vibecheck.core.config import OrgConfig, parse_repo_config, resolve
from vibecheck.core.context import Context, GitHubInfo, detect_languages
from vibecheck.core.coverage import build_coverage, coverage_frameworks
from vibecheck.core.engine import run_checks
from vibecheck.core.models import ModelInfo, Report, compute_score, compute_verdict
from vibecheck.core.policy import load_checks, load_frameworks, policy_version

REPO_CONFIG = ".vibecheck.yaml"


@dataclass
class ScanOptions:
    org: OrgConfig = field(default_factory=OrgConfig)
    ref: str | None = None
    frameworks: list[str] | None = None
    use_llm: bool | None = None  # None = follow org.llm_enabled
    summarize: bool = True
    clone_depth: int = 500  # commits of history (gitleaks scans them all)
    max_clone_mb: int | None = None  # abort if the checkout is larger
    github_token: str | None = None  # explicit token for a private repository
    private: bool = False  # private code: nothing derived from it goes to external search


def scan(target: str, opts: ScanOptions) -> Report:
    """`target` is a local path, 'owner/name' or a https://github.com/... URL."""
    with ExitStack() as stack:
        slug = github.parse_slug(target)
        info: GitHubInfo | None = None
        warnings: list[str] = []
        if slug:
            info = github.fetch_info(slug, opts.github_token)
            if info is None:
                warnings.append("GitHub metadata unavailable (no token or no access)")
            repo = stack.enter_context(github.clone(slug, opts.ref, opts.clone_depth, opts.max_clone_mb, opts.github_token)
            )
            app = slug
            repo_cfg_text = (
                github.read_default_branch_file(
                    repo, info.default_branch, REPO_CONFIG, opts.github_token
                )
                if opts.ref and info
                else _read(repo / REPO_CONFIG)
            )
        else:
            repo = Path(target).resolve()
            if not repo.is_dir():
                raise FileNotFoundError(f"not a directory or GitHub repo: {target}")
            app = repo.name
            repo_cfg_text = _read(repo / REPO_CONFIG)
            warnings.append("local scan: .vibecheck.yaml read from the working tree, not main")

        repo_cfg = parse_repo_config(repo_cfg_text, warnings)
        cfg = resolve(opts.org, repo_cfg, opts.frameworks, warnings)

        llm, model_info = _build_llm(opts, cfg.manifest.data_classification)
        ctx = Context(
            repo_path=repo,
            manifest=cfg.manifest,
            languages=detect_languages(repo),
            github=info,
            llm=llm,
            duplication=opts.org.duplication,
            external_search=cfg.manifest.data_classification != "confidential" and not opts.private,
        )
        checks = load_checks(opts.org.extra_policy_dirs)
        results = run_checks(ctx, checks, cfg)

        report = Report(
            app=app,
            commit=(ctx.git("rev-parse", "HEAD") or "").strip() or None,
            tool_version=__version__,
            policy_version=policy_version(opts.org.extra_policy_dirs),
            frameworks=sorted(cfg.frameworks),
            languages=sorted(ctx.languages),
            llm=model_info,
            verdict=compute_verdict(results),
            score=compute_score(results),
            warnings=cfg.warnings,
            results=results,
            coverage=build_coverage(results, load_frameworks(), coverage_frameworks(cfg.frameworks)),
        )
        if llm and opts.summarize:
            from vibecheck.agent.summary import comment_on_coverage, summarize

            try:
                report.summary = summarize(report, llm)
            except Exception as exc:  # noqa: BLE001  the summary is optional
                report.warnings.append(f"summary failed: {type(exc).__name__}")
            try:
                report.coverage_comment = comment_on_coverage(report, llm)
            except Exception as exc:  # noqa: BLE001  the comment is optional
                report.warnings.append(f"coverage comment failed: {type(exc).__name__}")
        return report


def _read(path: Path) -> str | None:
    return path.read_text() if path.is_file() else None


def _build_llm(opts: ScanOptions, data_classification: str):
    enabled = opts.org.llm_enabled if opts.use_llm is None else opts.use_llm
    if not enabled:
        return None, None
    from vibecheck.agent.llm import StrandsLLM
    from vibecheck.models.factory import build_model, enforce_provider_policy

    cfg = opts.org.model
    enforce_provider_policy(cfg, opts.org, data_classification)
    return StrandsLLM(build_model(cfg)), ModelInfo(provider=cfg.provider, model_id=cfg.model_id)

