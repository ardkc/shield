"""Ordered secret-detection rules using only the Python standard library."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, Optional, Pattern

Validator = Callable[[str], bool]


@dataclass(frozen=True)
class PatternRule:
    """Represents a single ordered masking rule."""

    name: str
    label: str
    regex: Pattern[str]
    value_group: int = 0
    validator: Optional[Validator] = None


def _is_maskable_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


def _is_maskable_ipv6(value: str) -> bool:
    # Avoid matching bare colons or partial tokens that are not valid IPv6.
    if ":" not in value:
        return False
    try:
        ip = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


# Ordered from most specific to most general so inner substrings
# (e.g., tokens inside Authorization headers) are handled consistently.
RULES: tuple[PatternRule, ...] = (
    PatternRule(
        name="auth_header",
        label="AUTH",
        regex=re.compile(
            r"(?i)\b((?:Proxy-)?Authorization\s*:\s*(?:(?:Bearer|Basic|Token|Digest)\s+)?)"
            r"([^\r\n\"']+)"
        ),
        value_group=2,
    ),
    PatternRule(
        name="cookie_header",
        label="COOKIE",
        regex=re.compile(
            r"(?i)\b((?:Set-)?Cookie\s*:\s*)([^\r\n\"']+)"
        ),
        value_group=2,
    ),
    PatternRule(
        name="jwt",
        label="JWT",
        regex=re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
    ),
    PatternRule(
        name="token",
        label="TOKEN",
        regex=re.compile(
            r"\b(?:"
            r"sk-ant-[A-Za-z0-9_-]{20,}"
            r"|sk-(?:proj-)?[A-Za-z0-9_-]{20,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|AIza[0-9A-Za-z_-]{35}"
            r"|xox[baprs]-[0-9A-Za-z-]{10,}"
            r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
            r")\b"
        ),
    ),
    PatternRule(
        name="email",
        label="EMAIL",
        regex=re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
    PatternRule(
        name="ipv4",
        label="IP",
        regex=re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
        validator=_is_maskable_ipv4,
    ),
    PatternRule(
        name="ipv6",
        label="IP",
        regex=re.compile(
            r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"
        ),
        validator=_is_maskable_ipv6,
    ),
)
