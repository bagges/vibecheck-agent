"""Which files ship with an application. Findings elsewhere are reported but do not fail checks."""
from __future__ import annotations

import re

# Tests, fixtures, examples and documentation hold sample keys, fake tokens and toy code on
# purpose. Findings there are real text, but they are not a problem of the shipped application.
NON_PRODUCTION = re.compile(
    r"(^|/)(tests?|__tests__|testdata|test_data|fixtures?|examples?|samples?|mocks?|__mocks__|"
    r"specs?|it|e2e|docs?|stories)(/|$)"
    r"|(_test|\.test|\.spec|\.stories)\.[^/]+$"
    r"|\.(md|rst|adoc)$"
    r"|\.(example|sample|tmpl|template)(\.[^/]+)?$",
    re.IGNORECASE,
)
# Shipped sample configuration ("defaults/dns-conf/cloudflare.ini") carries placeholder secrets.
SAMPLE_CONFIG = re.compile(r"(^|/)defaults?(/|$)|\.dist$", re.IGNORECASE)


def normalise(path: str | None) -> str:
    """Repository-relative path with forward slashes, without a ':line' suffix."""
    text = (path or "").replace("\\", "/")
    text = re.sub(r":\d+$", "", text)
    if "/repo/" in text and text.startswith("/"):  # absolute path inside a scan checkout
        text = text.split("/repo/", 1)[1]
    return text.lstrip("./") if text.startswith("./") else text


def is_non_production(path: str | None) -> bool:
    return bool(NON_PRODUCTION.search(normalise(path)))


def is_sample(path: str | None) -> bool:
    """Non-production code or shipped sample configuration."""
    return is_non_production(path) or bool(SAMPLE_CONFIG.search(normalise(path)))
