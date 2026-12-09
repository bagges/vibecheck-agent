import pytest
from pydantic import BaseModel

pytest.importorskip("strands")

from strands.types.exceptions import MaxTokensReachedException

from vibecheck.agent.llm import StrandsLLM


class Answer(BaseModel):
    value: int


def llm_with(replies):
    """A StrandsLLM whose model calls return or raise the given items in order."""
    llm = StrandsLLM(model=None)
    calls = []

    def fake_call(system, user):
        calls.append(user)
        reply = replies[len(calls) - 1]
        if isinstance(reply, Exception):
            raise reply
        return reply

    llm._call = fake_call
    return llm, calls


def test_ask_retries_after_max_tokens():
    llm, calls = llm_with([MaxTokensReachedException("cut off"), '{"value": 7}'])
    assert llm.ask("sys", "question", Answer).value == 7
    assert len(calls) == 2
    assert "cut off" in calls[1]


def test_ask_gives_up_after_repeated_max_tokens():
    err = MaxTokensReachedException("cut off")
    llm, calls = llm_with([err, err, err])
    with pytest.raises(RuntimeError, match="did not return valid output"):
        llm.ask("sys", "question", Answer)
    assert len(calls) == 3
