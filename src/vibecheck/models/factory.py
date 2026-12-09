"""Model providers. Add a provider here and in ModelConfig; nothing else changes."""

from __future__ import annotations

import os
from typing import Any

from vibecheck.core.config import ModelConfig, OrgConfig

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


class ProviderNotAllowed(RuntimeError):
    pass


def enforce_provider_policy(cfg: ModelConfig, org: OrgConfig, data_classification: str) -> None:
    allowed = org.allowed_providers.get(data_classification)
    if allowed is not None and cfg.provider not in allowed:
        raise ProviderNotAllowed(
            f"provider '{cfg.provider}' is not allowed for data classification "
            f"'{data_classification}' (allowed: {allowed})"
        )


def build_model(cfg: ModelConfig) -> Any:
    model_id = cfg.model_id or os.environ.get("VIBECHECK_MODEL_ID")
    if not model_id:
        raise ValueError("no model_id configured (model.model_id or VIBECHECK_MODEL_ID)")

    if cfg.provider == "bedrock":
        from strands.models import BedrockModel

        kwargs: dict[str, Any] = {"model_id": model_id, "max_tokens": cfg.max_tokens}
        if cfg.temperature is not None:
            kwargs["temperature"] = cfg.temperature
        if cfg.region:
            kwargs["region_name"] = cfg.region
        return BedrockModel(**kwargs)

    if cfg.provider == "openrouter":
        api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            raise ValueError("OPENROUTER_API_KEY is not set")
        from strands.models.openai import OpenAIModel

        params: dict[str, Any] = {"max_tokens": cfg.max_tokens}
        if cfg.temperature is not None:
            params["temperature"] = cfg.temperature
        if cfg.openrouter_deny_data_collection:
            params["extra_body"] = {"provider": {"data_collection": "deny"}}
        return OpenAIModel(
            client_args={"api_key": api_key, "base_url": OPENROUTER_BASE_URL},
            model_id=model_id,
            params=params,
        )

    raise ValueError(f"unknown provider {cfg.provider}")
