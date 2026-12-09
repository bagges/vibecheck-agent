"""Amazon Bedrock AgentCore Runtime entrypoint.

Invoke payload: {"repo": "owner/name", "ref": "main", "frameworks": ["soc2"], "llm": true}

The model, provider and policy come from the org config (env VIBECHECK_CONFIG), never from
the payload. Secrets (GITHUB_TOKEN, OPENROUTER_API_KEY) come from the environment.
"""

from __future__ import annotations

import os
from pathlib import Path

from bedrock_agentcore.runtime import BedrockAgentCoreApp

from vibecheck.core.config import load_org_config
from vibecheck.github import parse_slug
from vibecheck.models.factory import ProviderNotAllowed
from vibecheck.report.render import to_markdown
from vibecheck.service import ScanOptions, scan

app = BedrockAgentCoreApp()


@app.entrypoint
def invoke(payload: dict) -> dict:
    repo = str(payload.get("repo", ""))
    if not parse_slug(repo):
        return {"error": "payload.repo must be 'owner/name' or a https://github.com/ URL"}

    llm = payload.get("llm")
    if llm is not None and not isinstance(llm, bool):
        return {"error": "payload.llm must be true or false"}
    cfg_path = os.environ.get("VIBECHECK_CONFIG")
    try:
        opts = ScanOptions(
            org=load_org_config(Path(cfg_path) if cfg_path else None),
            ref=payload.get("ref"),
            frameworks=payload.get("frameworks"),
            use_llm=llm,
        )
        report = scan(repo, opts)
    except (ProviderNotAllowed, ValueError, FileNotFoundError, RuntimeError) as exc:
        return {"error": str(exc)}
    return {
        "verdict": report.verdict.value,
        "markdown": to_markdown(report),
        "report": report.model_dump(mode="json"),
    }


if __name__ == "__main__":
    app.run()
