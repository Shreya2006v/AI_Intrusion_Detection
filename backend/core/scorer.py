"""Explainable, evidence-only risk scoring (Stage 0.4 formula: B + F + C + D <= 100)."""

import math
from typing import Iterable, Tuple

from backend.core.models import NormalizedEvent, RuleCategory, SeverityLevel

BASE_WEIGHTS: dict[str, int] = {
    "RULE-001": 40,
    "RULE-003": 35,
    "RULE-002": 30,
    "RULE-004A": 30,
    "RULE-005": 20,
    "RULE-004B": 15,
}

_SIGNATURE_RULES = frozenset({"RULE-001", "RULE-002", "RULE-003"})

RECOMMENDED_ACTIONS: dict[RuleCategory, str] = {
    "sqli": "Review parameterized queries and input validation on the targeted endpoint.",
    "xss": "Verify output encoding and Content-Security-Policy on the targeted endpoint.",
    "path_traversal": "Verify path canonicalization and web-root access controls for sensitive files.",
    "auth_failure_burst": "Review authentication logs for this source and consider rate-limiting.",
    "auth_request_burst": "Verify authentication outcome logging and consider rate-limiting if unauthenticated.",
    "dir_scan": "Review 403/404 probing patterns and verify no unintended endpoints are exposed.",
}


def score_to_severity(score: int) -> SeverityLevel:
    if score >= 80:
        return "Critical"
    if score >= 55:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def compute_risk_score(
    rule_ids: Iterable[str],
    unique_events: list[NormalizedEvent],
) -> Tuple[int, SeverityLevel, dict[str, int]]:
    """Compute observable evidence risk score (0..100) without double-counting."""
    rules_set = set(rule_ids)
    base_weight = max((BASE_WEIGHTS.get(rid, 0) for rid in rules_set), default=0)

    n_events = len(unique_events)
    frequency_factor = min(25, int(6 * math.log2(n_events + 1)))

    has_sig_rule = bool(rules_set & _SIGNATURE_RULES)
    has_non_4xx = any(ev.status_code in (200, 302) for ev in unique_events)
    response_context_factor = 5 if (has_sig_rule and has_non_4xx) else 0

    distinct_paths = len({ev.normalized_path for ev in unique_events})
    path_breadth_factor = min(30, 6 * max(0, distinct_paths - 1))

    total = min(100, base_weight + frequency_factor + response_context_factor + path_breadth_factor)
    breakdown = {
        "base_weight": base_weight,
        "frequency_factor": frequency_factor,
        "response_context_factor": response_context_factor,
        "path_breadth_factor": path_breadth_factor,
    }
    return total, score_to_severity(total), breakdown
