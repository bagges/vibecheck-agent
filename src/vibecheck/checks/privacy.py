from __future__ import annotations

import re

from vibecheck.checks.derive import manifest_hint
from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status

TEXT_SUFFIXES = {
    ".py", ".java", ".kt", ".rs", ".go", ".ts", ".tsx", ".js", ".jsx", ".sql", ".yaml", ".yml",
    ".json", ".toml", ".html", ".xml", ".gradle", ".properties", ".prisma", ".graphql",
}  # fmt: skip

# Tracker domains and calls, not bare words: "amplitude" is also a word in translations.
TRACKERS = re.compile(
    r"googletagmanager\.com|google-analytics\.com|\bgtag\(|segment\.(?:com|io)|"
    r"mixpanel\.(?:com|init|track)|amplitude\.(?:com|getInstance|init)|hotjar\.com|"
    r"fullstory\.com|connect\.facebook\.net|\bfbq\(|clarity\.ms|posthog\.(?:com|init|capture)",
    re.IGNORECASE,
)
# Translations, tests and fixtures name fields and trackers without processing any data.
NOISE_PATH = re.compile(
    r"(^|/)(i18n|locales?|translations?|lang|tests?|__tests__|testdata|fixtures?|mocks?|"
    r"__mocks__|specs?|it|e2e|docs?|examples?|samples?)(/|$)|(_test|\.test|\.spec)\.",
    re.IGNORECASE,
)
PII_FIELDS = re.compile(
    r"\b(date_of_birth|dateOfBirth|birthdate|ssn|social_security|passport_?(?:number|no|id)|"
    r"national_id|iban|credit_card|card_number|phone_number|first_name|last_name|home_address)\b",
    re.IGNORECASE,
)


@register("data_classification_declared")
def data_classification_declared(ctx: Context) -> Outcome:
    # `internal` is also the default value, so only an explicitly set field counts.
    if "data_classification" in ctx.manifest.model_fields_set:
        return Outcome(Status.PASS, f"data classification: {ctx.manifest.data_classification}")
    # Nothing to find the answer in, but the code hints at it: only indicators make this a failure.
    indicators = _indicators(ctx)
    if not indicators:
        return Outcome(
            Status.PASS,
            "no classification declared, and no personal-data or tracker indicators found "
            "(treated as 'internal')",
        )
    hint = Finding(
        title="Declare the data classification", severity=Severity.LOW,
        detail=manifest_hint(classification="personal"), rule_id="hint",
    )  # fmt: skip
    if len(indicators) == 1:  # one field name is a hint, not evidence
        return Outcome(
            Status.NEEDS_REVIEW,
            "no classification declared, and 1 indicator of personal data or trackers found",
            [*indicators, hint],
        )
    return Outcome(
        Status.FAIL,
        f"no classification declared, but {len(indicators)} indicators of personal data or "
        "trackers found, so the app is probably 'personal'",
        [*indicators[:29], hint],
    )


def _indicators(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for path in ctx.files(max_bytes=300_000):
        if path.suffix not in TEXT_SUFFIXES:
            continue
        rel = path.relative_to(ctx.repo_path).as_posix()
        if NOISE_PATH.search(rel):
            continue
        text = ctx.read(path, limit=300_000)
        for kind, pattern in (("third-party tracker", TRACKERS), ("PII field", PII_FIELDS)):
            match = pattern.search(text)
            if match and (kind, match.group(0).lower()) not in seen:
                seen.add((kind, match.group(0).lower()))
                findings.append(
                    Finding(
                        title=f"{kind}: {match.group(0)}", severity=Severity.MEDIUM, location=rel
                    )
                )
    return findings


@register("personal_data_indicators")
def personal_data_indicators(ctx: Context) -> Outcome:
    findings = _indicators(ctx)
    declared = "data_classification" in ctx.manifest.model_fields_set
    if not findings:
        return Outcome(Status.PASS, "no personal-data or tracker indicators found")
    if ctx.manifest.data_classification in ("personal", "confidential"):
        return Outcome(
            Status.PASS,
            f"{len(findings)} indicator(s); app is declared as '{ctx.manifest.data_classification}'",
            findings[:30],
        )
    state = (
        f"app is declared '{ctx.manifest.data_classification}'"
        if declared else "no data classification is declared"
    )
    return Outcome(
        Status.NEEDS_REVIEW, f"{len(findings)} indicator(s) of personal data, but {state}",
        findings[:30],
    )


PRIVACY_DOC_NAME = re.compile(r"(privacy|gdpr|dpia|data[-_ ]?protection|retention|ropa)", re.IGNORECASE)
PRIVACY_TEXT = re.compile(r"(data retention|retention period|privacy notice|personal data)", re.IGNORECASE)


@register("privacy_documentation")
def privacy_documentation(ctx: Context) -> Outcome:
    for path in ctx.tracked_files():
        rel = path.relative_to(ctx.repo_path)
        is_doc = path.suffix.lower() in {".md", ".rst", ".txt", ".pdf", ".adoc"}
        if is_doc and PRIVACY_DOC_NAME.search(str(rel)):
            return Outcome(Status.PASS, f"found {rel}")
    readme = ctx.find_root_file("README")
    if readme and PRIVACY_TEXT.search(ctx.read(readme)):
        return Outcome(Status.PASS, f"{readme.name} describes data handling")
    return Outcome(Status.FAIL, "app handles personal data but no privacy/retention documentation")


LOG_CALL = re.compile(
    r"(log(ger|ging)?\.\w+|print(ln|f)?|console\.\w+|println!|log::\w+!|"
    r"fmt\.Print\w*|System\.out\.print\w*|slog\.\w+)\s*[(!]?[^\n]*"
    r"\b(password|passwd|secret|api[_-]?key|authorization|bearer|ssn|credit[_-]?card|card[_-]?number)\b",
    re.IGNORECASE,
)  # fmt: skip
CODE_SUFFIXES = {".py", ".java", ".kt", ".rs", ".go", ".ts", ".tsx", ".js", ".jsx"}


@register("sensitive_logging")
def sensitive_logging(ctx: Context) -> Outcome:
    findings: list[Finding] = []
    for path in ctx.tracked_files():
        rel = path.relative_to(ctx.repo_path)
        if path.suffix not in CODE_SUFFIXES or any("test" in p.lower() for p in rel.parts):
            continue
        for lineno, line in enumerate(ctx.read(path, 300_000).splitlines(), 1):
            if LOG_CALL.search(line):
                findings.append(
                    Finding(
                        title="Log statement mentions a sensitive value",
                        severity=Severity.MEDIUM,
                        location=f"{rel}:{lineno}",
                        detail=line.strip()[:120],
                    )
                )
    if findings:
        return Outcome(Status.NEEDS_REVIEW, f"{len(findings)} log statement(s) to review",
                       findings[:30])  # fmt: skip
    return Outcome(Status.PASS, "no log statements mentioning passwords, keys or card data")
