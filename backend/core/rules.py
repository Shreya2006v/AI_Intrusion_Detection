"""Deterministic stateless signature rules (RULE-001 to RULE-003)."""

from dataclasses import dataclass
import re
from typing import Tuple
from uuid import NAMESPACE_URL, uuid5

from backend.config import RULESET_VERSION
from backend.core.models import NormalizedEvent, RuleCategory, RuleMatch


@dataclass(frozen=True)
class StatelessRule:
    rule_id: str
    category: RuleCategory
    patterns: Tuple[re.Pattern[str], ...]
    fields: Tuple[str, ...]
    explanation: str


STATELESS_RULES: Tuple[StatelessRule, ...] = (
    StatelessRule(
        rule_id="RULE-001",
        category="sqli",
        fields=("normalized_path", "decoded_query"),
        patterns=(
            re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
            re.compile(r"'\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'[^'\n]{1,32}'\s*=\s*'[^'\n]{1,32}')", re.IGNORECASE),
            re.compile(r"\b(?:sleep|benchmark|waitfor\s+delay)\s*\(", re.IGNORECASE),
            re.compile(r"\binformation_schema\b", re.IGNORECASE),
            re.compile(r";\s*drop\s+table\b", re.IGNORECASE),
            re.compile(r"'\s*--"),
        ),
        explanation="Matched SQL injection syntax in request path or decoded query.",
    ),
    StatelessRule(
        rule_id="RULE-002",
        category="xss",
        fields=("normalized_path", "decoded_query"),
        patterns=(
            re.compile(r"<script\b", re.IGNORECASE),
            re.compile(r"javascript\s*:", re.IGNORECASE),
            re.compile(r"\bon(?:error|load|mouseover|focus|click)\s*=", re.IGNORECASE),
            re.compile(r"<(?:iframe|svg|img)\b[^>]{0,200}\b(?:src|onerror|onload)\s*=", re.IGNORECASE),
        ),
        explanation="Matched cross-site scripting vector in request path or decoded query.",
    ),
    StatelessRule(
        rule_id="RULE-003",
        category="path_traversal",
        fields=("raw_path", "normalized_path"),
        patterns=(
            re.compile(r"(?:\.\.[/\\]){2,}"),
            re.compile(r"(?:/etc/passwd|/etc/shadow|[/\\]win\.ini)\b", re.IGNORECASE),
            re.compile(r"(?:/\.env\b|/\.git/(?:config|head)\b|/wp-config\.php\b)", re.IGNORECASE),
        ),
        explanation="Matched directory traversal sequence or sensitive file path probe.",
    ),
)


def evaluate_stateless_rules(
    event: NormalizedEvent,
    *,
    rule_version: str = RULESET_VERSION,
) -> list[RuleMatch]:
    """Evaluate RULE-001..RULE-003 against a single NormalizedEvent."""
    hits: list[RuleMatch] = []
    for rule in STATELESS_RULES:
        matched = False
        for field_name in rule.fields:
            value = getattr(event, field_name)[:4096]
            if not value:
                continue
            for pattern in rule.patterns:
                m = pattern.search(value)
                if m:
                    hit_id = str(uuid5(NAMESPACE_URL, f"{event.event_id}:{rule.rule_id}:{rule_version}"))
                    hits.append(
                        RuleMatch(
                            hit_id=hit_id,
                            event_id=event.event_id,
                            rule_id=rule.rule_id,
                            rule_version=rule_version,
                            category=rule.category,
                            matched_field=field_name,
                            matched_span=m.group(0)[:256],
                            explanation=rule.explanation,
                        )
                    )
                    matched = True
                    break
            if matched:
                break
    return hits
