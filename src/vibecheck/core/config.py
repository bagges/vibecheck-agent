"""Layered configuration: defaults < org config < repo config < CLI overrides.

Security rules:
* Repo config cannot choose the model/provider, cannot disable locked checks,
  and cannot remove locked frameworks.
* A repo disabling a check is a *waiver*: it needs `reason`, `approved_by`
  and a future `expires` date. Invalid or expired waivers are ignored (the check
  keeps running) and a warning is recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vibecheck.core.models import Severity
from vibecheck.core.policy import CheckDef, load_frameworks

DataClassification = Literal["public", "internal", "personal", "confidential"]


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: str | None = None
    data_classification: DataClassification = "internal"
    environment: str | None = None
    homepage: str | None = None  # public web page of the app (https only), checked for owner/support


class CheckOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    severity: Severity | None = None
    reason: str | None = None
    approved_by: str | None = None
    expires: date | None = None


class FrameworkEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    add: list[str] = Field(default_factory=list)
    remove: list[str] = Field(default_factory=list)


class Locks(BaseModel):
    model_config = ConfigDict(extra="forbid")
    checks: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)


class ModelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["bedrock", "openrouter"] = "bedrock"
    model_id: str | None = None
    region: str | None = None  # bedrock only
    temperature: float | None = 0.0  # null = do not send it (some models, e.g. Ergo, reject it)
    max_tokens: int = 4096
    # openrouter only: ask OpenRouter to route only to providers that do not store/train on prompts
    openrouter_deny_data_collection: bool = True


class DuplicationConfig(BaseModel):
    """Sources for GOV-001 (is there already an application with the same features?)."""

    model_config = ConfigDict(extra="forbid")
    cncf: bool = True  # CNCF Landscape (downloaded and cached)
    github: bool = True  # GitHub repository search (never used for `confidential` apps)
    catalog_files: list[Path] = Field(default_factory=list)  # internal app catalogs (YAML/JSON)
    cache_dir: Path | None = None  # default: ~/.cache/vibecheck


class OrgConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    frameworks: list[str] = Field(default_factory=lambda: ["owasp_asvs", "internal"])
    # data classification -> frameworks that are switched on automatically
    auto_frameworks: dict[str, list[str]] = Field(
        default_factory=lambda: {"personal": ["gdpr"], "confidential": ["gdpr"]}
    )
    categories: dict[str, bool] = Field(default_factory=dict)
    checks: dict[str, CheckOverride] = Field(default_factory=dict)
    locked: Locks = Field(default_factory=Locks)
    llm_enabled: bool = False
    model: ModelConfig = Field(default_factory=ModelConfig)
    # data classification -> providers allowed to see that app's code
    allowed_providers: dict[str, list[str]] = Field(
        default_factory=lambda: {"personal": ["bedrock"], "confidential": ["bedrock"]}
    )
    extra_policy_dirs: list[Path] = Field(default_factory=list)
    duplication: DuplicationConfig = Field(default_factory=DuplicationConfig)


class RepoConfig(BaseModel):
    """`.vibecheck.yaml` in the scanned repository. Deliberately has no `model` section."""

    model_config = ConfigDict(extra="forbid")
    manifest: Manifest = Field(default_factory=Manifest)
    frameworks: list[str] | FrameworkEdit | None = None
    checks: dict[str, CheckOverride] = Field(default_factory=dict)


@dataclass
class Decision:
    """What to do with one check."""

    action: Literal["run", "disabled", "waived"]
    severity: Severity
    note: str | None = None


@dataclass
class EffectiveConfig:
    frameworks: set[str]
    manifest: Manifest
    org: OrgConfig
    repo: RepoConfig
    warnings: list[str] = field(default_factory=list)

    def decide(self, check: CheckDef, today: date | None = None) -> Decision:
        today = today or date.today()
        severity = check.severity
        locked = check.id in self.org.locked.checks

        enabled = locked or not check.mappings or bool(self.frameworks & set(check.mappings))
        note: str | None = None

        if self.org.categories.get(check.category) is False and not locked:
            enabled, note = False, f"category '{check.category}' disabled by org config"

        org_ov = self.org.checks.get(check.id)
        if org_ov:
            if org_ov.severity:
                severity = org_ov.severity
            if org_ov.enabled is not None and not locked:
                enabled = org_ov.enabled
                note = org_ov.reason or ("disabled by org config" if not enabled else None)
            if not enabled:
                return Decision("disabled", severity, note)

        repo_ov = self.repo.checks.get(check.id)
        if repo_ov:
            if repo_ov.severity:
                severity = repo_ov.severity
            if repo_ov.enabled is False:
                problem = _waiver_problem(repo_ov, today)
                if locked:
                    self.warnings.append(f"{check.id}: locked by org, repo waiver ignored")
                elif problem:
                    self.warnings.append(f"{check.id}: waiver ignored ({problem})")
                else:
                    until = repo_ov.expires.isoformat() if repo_ov.expires else "?"
                    return Decision(
                        "waived",
                        severity,
                        f"waived by {repo_ov.approved_by} until {until}: {repo_ov.reason}",
                    )
            elif repo_ov.enabled is True and not enabled:
                enabled, note = True, "enabled by repo config"

        if not enabled:
            return Decision("disabled", severity, note or "not selected by any active framework")
        return Decision("run", severity, note)


def _waiver_problem(ov: CheckOverride, today: date) -> str | None:
    if not ov.reason or not ov.approved_by or not ov.expires:
        return "needs reason, approved_by and expires"
    if ov.expires < today:
        return f"expired on {ov.expires.isoformat()}"
    return None


def load_yaml_model[T: BaseModel](path: Path, model: type[T]) -> T:
    return model.model_validate(yaml.safe_load(path.read_text()) or {})


def load_org_config(path: Path | None) -> OrgConfig:
    return load_yaml_model(path, OrgConfig) if path else OrgConfig()


def parse_repo_config(text: str | None, warnings: list[str]) -> RepoConfig:
    """Invalid repo config is ignored, which can only make the scan stricter."""
    if not text:
        return RepoConfig()
    try:
        return RepoConfig.model_validate(yaml.safe_load(text) or {})
    except (ValidationError, yaml.YAMLError) as exc:
        first = str(exc).splitlines()[0]
        warnings.append(f".vibecheck.yaml ignored because it is invalid: {first}")
        return RepoConfig()


def resolve(
    org: OrgConfig,
    repo: RepoConfig,
    cli_frameworks: list[str] | None = None,
    warnings: list[str] | None = None,
) -> EffectiveConfig:
    warnings = warnings if warnings is not None else []
    known = set(load_frameworks())

    frameworks = set(org.frameworks)
    locked_fw = set(org.locked.frameworks)
    frameworks |= locked_fw

    if isinstance(repo.frameworks, list):
        requested = set(repo.frameworks)
        removed = frameworks - requested - locked_fw
        frameworks = requested | locked_fw
        if removed:
            warnings.append(f"repo config dropped org frameworks: {sorted(removed)}")
    elif isinstance(repo.frameworks, FrameworkEdit):
        frameworks |= set(repo.frameworks.add)
        refused = set(repo.frameworks.remove) & locked_fw
        if refused:
            warnings.append(f"frameworks locked by org, cannot remove: {sorted(refused)}")
        frameworks -= set(repo.frameworks.remove) - locked_fw

    for fw in org.auto_frameworks.get(repo.manifest.data_classification, []):
        frameworks.add(fw)

    if cli_frameworks:
        frameworks |= set(cli_frameworks)

    unknown = frameworks - known
    if unknown:
        warnings.append(f"unknown frameworks ignored: {sorted(unknown)}")
        frameworks -= unknown

    return EffectiveConfig(
        frameworks=frameworks, manifest=repo.manifest, org=org, repo=repo, warnings=warnings
    )


def not_applicable(check: CheckDef, languages: set[str], classification: str) -> bool:
    aw = check.applies_when
    if aw.languages and not (set(aw.languages) & languages):
        return True
    return bool(aw.data_classification and classification not in aw.data_classification)


__all__ = [
    "Decision",
    "DuplicationConfig",
    "EffectiveConfig",
    "Manifest",
    "ModelConfig",
    "OrgConfig",
    "RepoConfig",
    "load_org_config",
    "not_applicable",
    "parse_repo_config",
    "resolve",
]
