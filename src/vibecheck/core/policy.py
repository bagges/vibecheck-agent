"""Check definitions (YAML) and framework catalogue."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from vibecheck.core.models import Severity

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


class AppliesWhen(BaseModel):
    languages: list[str] = Field(default_factory=list)  # any-of; empty = all
    data_classification: list[str] = Field(default_factory=list)  # any-of; empty = all


class CheckDef(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    description: str = ""
    implementation: str
    mappings: dict[str, list[str]] = Field(default_factory=dict)
    applies_when: AppliesWhen = Field(default_factory=AppliesWhen)
    requires_llm: bool = False


class FrameworkDef(BaseModel):
    id: str
    name: str
    description: str = ""
    controls: dict[str, str] = Field(default_factory=dict)  # optional catalogue for gap reporting


def _policy_dirs(extra: list[Path] | None) -> list[Path]:
    return [POLICY_DIR, *(extra or [])]


def load_checks(extra_dirs: list[Path] | None = None) -> dict[str, CheckDef]:
    checks: dict[str, CheckDef] = {}
    for base in _policy_dirs(extra_dirs):
        for path in sorted((base / "checks").glob("*.yaml")):
            check = CheckDef.model_validate(yaml.safe_load(path.read_text()))
            checks[check.id] = check
    return checks


def load_frameworks() -> dict[str, FrameworkDef]:
    data = yaml.safe_load((POLICY_DIR / "frameworks.yaml").read_text())
    return {f["id"]: FrameworkDef.model_validate(f) for f in data["frameworks"]}


def policy_version(extra_dirs: list[Path] | None = None) -> str:
    """Short content hash of all policy files, recorded in every report."""
    digest = hashlib.sha256()
    for base in _policy_dirs(extra_dirs):
        for path in sorted(base.rglob("*.yaml")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]
