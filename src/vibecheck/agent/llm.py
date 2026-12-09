"""LLM access via Strands. Works with any Strands model (Bedrock, OpenRouter, ...)."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ValidationError

MAX_ATTEMPTS = 3


def extract_json(text: str) -> Any:
    """Parse the outermost JSON object in `text` (models sometimes wrap it in prose/fences)."""
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in model output")
    return json.loads(re.sub(r",\s*([}\]])", r"\1", text[start : end + 1]))


class StrandsLLM:
    def __init__(self, model: Any):
        self._model = model

    def _call(self, system: str, user: str) -> str:
        from strands import Agent

        # A fresh agent per call: no state is shared between questions or repos, and no tools.
        agent = Agent(model=self._model, system_prompt=system, tools=[], callback_handler=None)
        return str(agent(user))

    def ask[T: BaseModel](self, system: str, user: str, schema: type[T]) -> T:
        from strands.types.exceptions import MaxTokensReachedException

        prompt = user
        last_error: Exception | None = None
        for _ in range(MAX_ATTEMPTS):
            try:
                return schema.model_validate(extract_json(self._call(system, prompt)))
            except MaxTokensReachedException as exc:
                # Reasoning models can use the whole output budget before they answer.
                last_error = exc
                prompt = f"{user}\n\nYour previous answer was cut off. Reason briefly and reply with the JSON only."
            except (ValueError, ValidationError) as exc:
                last_error = exc
                prompt = f"{user}\n\nYour previous answer was invalid ({exc}). Reply with valid JSON only."
        raise RuntimeError(f"model did not return valid output: {last_error}")
