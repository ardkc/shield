"""Core deterministic mask and unmask engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Sequence

from shield.patterns import RULES, PatternRule
from shield.store import MappingStore


@dataclass(frozen=True)
class MaskResult:
    """Output and per-label replacement counts from masking."""

    text: str
    stats: Dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.stats.values())


@dataclass(frozen=True)
class UnmaskResult:
    """Output and replacement count from unmasking."""

    text: str
    count: int = 0


def _allocate_placeholder(label: str, store: MappingStore) -> str:
    """Allocate the next unused <LABEL_N> placeholder in the store."""
    next_num = store.counters.get(label, 0) + 1
    while f"<{label}_{next_num}>" in store.mappings:
        next_num += 1
    store.counters[label] = next_num
    return f"<{label}_{next_num}>"


def mask_text(
    text: str,
    store: MappingStore,
    rules: Sequence[PatternRule] = RULES,
) -> MaskResult:
    """Replace sensitive values in text with deterministic placeholders.

    Mutates ``store`` in place so callers can persist updated mappings.
    """
    value_to_placeholder: Dict[str, str] = {
        original: placeholder for placeholder, original in store.mappings.items()
    }
    stats: Dict[str, int] = {}
    result = text

    for rule in rules:
        def _replace(match: re.Match[str], _rule: PatternRule = rule) -> str:
            full_text = match.group(0)
            group_idx = _rule.value_group

            if group_idx > 0:
                full_start = match.start(0)
                val_start, val_end = match.span(group_idx)
                raw_value = match.group(group_idx)
                leading_ws_len = len(raw_value) - len(raw_value.lstrip())
                trailing_ws_len = len(raw_value) - len(raw_value.rstrip())
                secret = raw_value.strip()

                if not secret:
                    return full_text

                prefix = full_text[: val_start - full_start + leading_ws_len]
                suffix = full_text[val_end - full_start - trailing_ws_len :]
            else:
                secret = full_text
                prefix = ""
                suffix = ""

            # Never re-mask an existing placeholder emitted by an earlier rule or run.
            if secret in store.mappings:
                return full_text

            if _rule.validator is not None and not _rule.validator(secret):
                return full_text

            placeholder = value_to_placeholder.get(secret)
            if placeholder is None:
                placeholder = _allocate_placeholder(_rule.label, store)
                store.mappings[placeholder] = secret
                value_to_placeholder[secret] = placeholder

            stats[_rule.label] = stats.get(_rule.label, 0) + 1
            return f"{prefix}{placeholder}{suffix}"

        result = rule.regex.sub(_replace, result)

    return MaskResult(text=result, stats=stats)


def unmask_text(text: str, store: MappingStore) -> UnmaskResult:
    """Restore placeholders back to their original values in a single pass."""
    if not store.mappings:
        return UnmaskResult(text=text, count=0)

    # Sort longest-first and use one regex pass so <IP_1> never corrupts <IP_10>
    # and restored secret text is never re-scanned.
    ordered_keys = sorted(store.mappings.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(k) for k in ordered_keys))

    count = 0

    def _restore(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return store.mappings[match.group(0)]

    restored = pattern.sub(_restore, text)
    return UnmaskResult(text=restored, count=count)
