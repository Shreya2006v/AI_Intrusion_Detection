"""Batch-scoped temporal correlator and stateful rules (RULE-004A, RULE-004B, RULE-005)."""

from collections import OrderedDict, defaultdict, deque
from datetime import timedelta
from typing import Optional
from uuid import NAMESPACE_URL, uuid5

from backend.config import AUTH_ENDPOINTS, MAX_TRACKED_KEYS, RULESET_VERSION, SESSION_GAP_SECONDS
from backend.core.models import CorrelationResult, Incident, NormalizedEvent, RuleCategory, RuleMatch
from backend.core.scorer import RECOMMENDED_ACTIONS, compute_risk_score

_STATIC_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
)
_MAX_WINDOW_SECONDS = 120


def _is_auth_path(normalized_path: str) -> bool:
    lowered = normalized_path.lower().rstrip("/") or "/"
    return any(lowered == ep or lowered.startswith(ep + "/") for ep in AUTH_ENDPOINTS)


def _is_static_asset(normalized_path: str) -> bool:
    lowered = normalized_path.lower()
    return lowered == "/robots.txt" or lowered.endswith(_STATIC_EXTENSIONS)


def _make_hit(
    ev: NormalizedEvent,
    rule_id: str,
    category: RuleCategory,
    span: str,
    explanation: str,
    ruleset_version: str,
) -> RuleMatch:
    return RuleMatch(
        hit_id=str(uuid5(NAMESPACE_URL, f"{ev.event_id}:{rule_id}:{ruleset_version}")),
        event_id=ev.event_id,
        rule_id=rule_id,
        rule_version=ruleset_version,
        category=category,
        matched_field="window_aggregate",
        matched_span=span[:256],
        explanation=explanation,
    )


def correlate_batch(
    events: list[NormalizedEvent],
    stateless_hits: list[RuleMatch],
    *,
    ingestion_id: str,
    ruleset_version: str = RULESET_VERSION,
    max_tracked_keys: int = MAX_TRACKED_KEYS,
    session_gap_seconds: int = SESSION_GAP_SECONDS,
    _debug_state: Optional[dict[str, object]] = None,
) -> CorrelationResult:
    """Run stateful sliding-window rules and group all hits into deterministic incidents."""
    sorted_events = sorted(events, key=lambda e: (e.timestamp_utc, e.line_number))
    event_by_id = {e.event_id: e for e in sorted_events}

    windows: OrderedDict[tuple[str, str, str, str], deque[NormalizedEvent]] = OrderedDict()
    emitted_by_rule: dict[str, set[str]] = defaultdict(set)
    stateful_hits: list[RuleMatch] = []
    overflow_count = 0

    def _release_emitted(rule_id: str, event_ids) -> None:
        emitted = emitted_by_rule.get(rule_id)
        if not emitted:
            return
        for eid in event_ids:
            emitted.discard(eid)
        if not emitted:
            del emitted_by_rule[rule_id]

    def _evict_if_needed(key: tuple[str, str, str, str], now_ts) -> None:
        nonlocal overflow_count
        if key in windows:
            windows.move_to_end(key)
            return
        if len(windows) >= max_tracked_keys:
            expired_cutoff = now_ts - timedelta(seconds=_MAX_WINDOW_SECONDS)
            stale_keys = [k for k, dq in windows.items() if not dq or dq[-1].timestamp_utc < expired_cutoff]
            for sk in stale_keys:
                stale_dq = windows.pop(sk)
                _release_emitted(sk[3], (e.event_id for e in stale_dq))
            while len(windows) >= max_tracked_keys and windows:
                evicted_key, evicted_dq = windows.popitem(last=False)
                _release_emitted(evicted_key[3], (e.event_id for e in evicted_dq))
                overflow_count += 1

    def _process_window(
        ev: NormalizedEvent,
        rule_id: str,
        category: RuleCategory,
        window_sec: int,
        threshold: int,
        distinct_by_path: bool,
        explanation: str,
    ) -> None:
        key = (ev.src_ip, ev.target_service, ev.reported_user or "unknown", rule_id)
        _evict_if_needed(key, ev.timestamp_utc)
        dq = windows.setdefault(key, deque())
        dq.append(ev)
        cutoff = ev.timestamp_utc - timedelta(seconds=window_sec)
        expired_ids: list[str] = []
        while dq and dq[0].timestamp_utc < cutoff:
            expired_ids.append(dq.popleft().event_id)
        if expired_ids:
            _release_emitted(rule_id, expired_ids)

        metric = len({e.normalized_path for e in dq}) if distinct_by_path else len(dq)
        if metric >= threshold:
            span = f"{ev.src_ip} ({metric} {'distinct paths' if distinct_by_path else 'events'} in {window_sec}s)"
            emitted = emitted_by_rule[rule_id]
            for w_ev in dq:
                if w_ev.event_id not in emitted:
                    emitted.add(w_ev.event_id)
                    stateful_hits.append(_make_hit(w_ev, rule_id, category, span, explanation, ruleset_version))

    for ev in sorted_events:
        if not ev.timestamp_parsed:
            continue

        if ev.auth_outcome == "failure":
            _process_window(
                ev, "RULE-004A", "auth_failure_burst", 120, 5, False,
                "Explicit authentication failure burst within 120s window.",
            )
        elif ev.method == "POST" and ev.auth_outcome == "unknown" and _is_auth_path(ev.normalized_path):
            _process_window(
                ev, "RULE-004B", "auth_request_burst", 120, 10, False,
                "Repeated authentication requests with unconfirmed outcome within 120s window.",
            )

        if ev.status_code in (403, 404) and not _is_static_asset(ev.normalized_path):
            _process_window(
                ev, "RULE-005", "dir_scan", 60, 10, True,
                "Directory enumeration across distinct non-static paths within 60s window.",
            )

    if _debug_state is not None:
        _debug_state["emitted_by_rule"] = {r: set(ids) for r, ids in emitted_by_rule.items()}

    windows.clear()
    emitted_by_rule.clear()

    all_hits = list(stateless_hits) + stateful_hits
    grouped: dict[tuple[str, str, RuleCategory, str], list[tuple[NormalizedEvent, RuleMatch]]] = defaultdict(list)
    for hit in all_hits:
        ev = event_by_id.get(hit.event_id)
        if ev is None:
            continue
        gkey = (ev.src_ip, ev.target_service, hit.category, ev.reported_user or "unknown")
        grouped[gkey].append((ev, hit))
    del all_hits, event_by_id, sorted_events

    incidents: list[Incident] = []
    links: list[tuple[str, str]] = []
    gap = timedelta(seconds=session_gap_seconds)

    for (src_ip, target_service, category, user_key), pairs in grouped.items():
        pairs.sort(key=lambda pair: (pair[0].timestamp_utc, pair[0].line_number))
        sessions: list[list[tuple[NormalizedEvent, RuleMatch]]] = []
        for ev, hit in pairs:
            if not sessions or (ev.timestamp_utc - sessions[-1][-1][0].timestamp_utc) > gap:
                sessions.append([(ev, hit)])
            else:
                sessions[-1].append((ev, hit))

        for sess in sessions:
            unique_events_map: dict[str, NormalizedEvent] = {}
            rule_ids: set[str] = set()
            for ev, hit in sess:
                unique_events_map[ev.event_id] = ev
                rule_ids.add(hit.rule_id)

            unique_events = list(unique_events_map.values())
            first_ev = unique_events[0]
            last_ev = unique_events[-1]
            dedup_key = (
                f"{ruleset_version}|{ingestion_id}|{src_ip}|{target_service}|"
                f"{category}|{user_key}|{first_ev.timestamp_utc.isoformat()}|{first_ev.event_id}"
            )
            incident_id = str(uuid5(NAMESPACE_URL, dedup_key))
            risk_score, severity, breakdown = compute_risk_score(rule_ids, unique_events)

            incidents.append(
                Incident(
                    incident_id=incident_id,
                    ingestion_id=ingestion_id,
                    dedup_key=dedup_key,
                    ruleset_version=ruleset_version,
                    title=f"{category.replace('_', ' ').title()} from {src_ip} on {target_service}",
                    category=category,
                    src_ip=src_ip,
                    target_service=target_service,
                    reported_user=first_ev.reported_user,
                    user_identity_trust=first_ev.user_identity_trust,
                    first_seen_utc=first_ev.timestamp_utc,
                    last_seen_utc=last_ev.timestamp_utc,
                    event_count=len(unique_events),
                    distinct_paths=len({e.normalized_path for e in unique_events}),
                    rule_ids=sorted(rule_ids),
                    is_multi_category_source=False,
                    risk_score=risk_score,
                    severity=severity,
                    score_breakdown=breakdown,
                    status="open",
                    recommended_action=RECOMMENDED_ACTIONS[category],
                )
            )
            for ev in unique_events:
                links.append((incident_id, ev.event_id))

    categories_by_ip: dict[str, set[str]] = defaultdict(set)
    for inc in incidents:
        categories_by_ip[inc.src_ip].add(inc.category)
    for inc in incidents:
        if len(categories_by_ip[inc.src_ip]) >= 2:
            inc.is_multi_category_source = True

    incidents.sort(key=lambda i: (i.last_seen_utc, i.incident_id), reverse=True)
    return CorrelationResult(
        stateful_hits=stateful_hits,
        incidents=incidents,
        incident_event_links=links,
        correlation_incomplete=overflow_count > 0,
        correlation_overflow_count=overflow_count,
    )
