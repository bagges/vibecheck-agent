"""Importing this package registers all check implementations."""

from vibecheck.checks import (  # noqa: F401
    compliance,
    documentation,
    duplication,
    maintainer,
    privacy,
    security,
    supply_chain,
)
