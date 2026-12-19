import { useEffect, useMemo, useRef, useState } from "react";

const SEVERITY_TOKEN = {
  Critical: { color: "var(--sev-critical)", bg: "var(--sev-critical-bg)", bd: "var(--sev-critical-bd)" },
  High: { color: "var(--sev-high)", bg: "var(--sev-high-bg)", bd: "var(--sev-high-bd)" },
  Medium: { color: "var(--sev-medium)", bg: "var(--sev-medium-bg)", bd: "var(--sev-medium-bd)" },
  Low: { color: "var(--sev-low)", bg: "var(--sev-low-bg)", bd: "var(--sev-low-bd)" },
};

const RULE_BASE_WEIGHTS = {
  "RULE-001": 40,
  "RULE-003": 35,
  "RULE-002": 30,
  "RULE-004A": 30,
  "RULE-005": 20,
  "RULE-004B": 15,
};

const SCORE_FACTORS = [
  {
    key: "base_weight",
    label: "Rule Base Weight",
    max: 40,
    help: "Highest base weight among contributing detection rules (global scale / 40).",
  },
  {
    key: "frequency_factor",
    label: "Event Frequency",
    max: 25,
    help: "Contribution from repeated correlated events in the incident session.",
  },
  {
    key: "response_context_factor",
    label: "Response Context (200/302)",
    max: 5,
    help: "Adds +5 when a signature rule observed HTTP 200/302; indicates review priority, not confirmed exploitation.",
  },
  {
    key: "path_breadth_factor",
    label: "Path Breadth",
    max: 30,
    help: "Contribution from the number of distinct targeted URL paths.",
  },
];

function formatUtcShort(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace(/(\.\d+)?(\+00:00|Z)$/i, "Z");
}

function resolveDrivingRules(ruleHits = []) {
  const uniqueIds = Array.from(new Set(ruleHits.map((h) => h.rule_id).filter(Boolean))).sort();
  if (uniqueIds.length === 0) return { rules: [], weight: null };
  let maxWeight = -1;
  for (const rid of uniqueIds) {
    const w = RULE_BASE_WEIGHTS[rid] ?? 0;
    if (w > maxWeight) maxWeight = w;
  }
  const driving = uniqueIds.filter((rid) => (RULE_BASE_WEIGHTS[rid] ?? 0) === maxWeight);
  return { rules: driving, weight: maxWeight >= 0 ? maxWeight : null };
}

function groupRuleHits(ruleHits = []) {
  const groups = [];
  const aggregateMap = new Map();
  for (const hit of ruleHits) {
    if (hit.matched_field === "window_aggregate") {
      const key = `${hit.rule_id}::${hit.matched_field}::${hit.explanation}`;
      const existing = aggregateMap.get(key);
      if (existing) {
        existing.count += 1;
        existing.spans.push(hit.matched_span);
      } else {
        const entry = {
          key,
          isAggregate: true,
          hit,
          count: 1,
          spans: [hit.matched_span],
        };
        aggregateMap.set(key, entry);
        groups.push(entry);
      }
    } else {
      groups.push({
        key: hit.hit_id,
        isAggregate: false,
        hit,
        count: 1,
        spans: [hit.matched_span],
      });
    }
  }
  return groups;
}

function CopyButton({ value, label = "Copy", ariaLabel }) {
  const [copyState, setCopyState] = useState("idle");
  const timerRef = useRef(null);
  const hasValue = typeof value === "string" && value.length > 0;

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    if (!hasValue) return;
    if (timerRef.current) clearTimeout(timerRef.current);
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(value);
      setCopyState("copied");
    } catch {
      setCopyState("error");
    }
    timerRef.current = setTimeout(() => setCopyState("idle"), 1500);
  };

  const text =
    copyState === "copied" ? "Copied" : copyState === "error" ? "Copy failed" : label;

  return (
    <button
      type="button"
      onClick={handleCopy}
      disabled={!hasValue}
      aria-label={ariaLabel || label}
      aria-live="polite"
      className={`text-[11px] font-medium px-2.5 py-1 min-h-[28px] rounded border transition-colors disabled:opacity-40 disabled:cursor-not-allowed shrink-0 ${
        copyState === "error"
          ? "bg-[var(--err-bg)] border-[var(--err-bd)] text-[var(--err)]"
          : copyState === "copied"
            ? "bg-[var(--ok-bg)] border-[var(--ok-bd)] text-[var(--ok)]"
            : "bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
      }`}
    >
      {text}
    </button>
  );
}

export default function IncidentModal({
  incident,
  variant = "drawer",
  isLoading,
  error,
  activeIpQuery = "",
  onFilterByIp,
  onClose,
}) {
  const isOpen = Boolean(incident || isLoading || error);
  const isDocked = variant === "docked";
  const closeBtnRef = useRef(null);
  const openerRef = useRef(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (isOpen && !wasOpenRef.current) {
      openerRef.current = document.activeElement;
      if (!isDocked) {
        setTimeout(() => closeBtnRef.current?.focus(), 0);
      }
    } else if (!isOpen && wasOpenRef.current) {
      const opener = openerRef.current;
      openerRef.current = null;
      if (opener && typeof opener.focus === "function") {
        setTimeout(() => opener.focus(), 0);
      }
    }
    wasOpenRef.current = isOpen;
  }, [isOpen, isDocked]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen, onClose]);

  const driving = useMemo(() => resolveDrivingRules(incident?.rule_hits), [incident?.rule_hits]);
  const groupedHits = useMemo(() => groupRuleHits(incident?.rule_hits), [incident?.rule_hits]);

  if (!isOpen) return null;

  const sev = SEVERITY_TOKEN[incident?.severity] || SEVERITY_TOKEN.Low;
  const srcIp = typeof incident?.src_ip === "string" ? incident.src_ip : "";
  const isIpFilterActive = Boolean(srcIp && activeIpQuery.trim() === srcIp);

  const containerClass = isDocked
    ? "bg-[var(--bg-surface)] flex flex-col min-h-0 h-full overflow-hidden"
    : "fixed z-30 left-3 right-3 bottom-3 max-h-[62vh] md:left-auto md:top-16 md:right-4 md:bottom-4 md:w-[440px] lg:w-[480px] md:max-h-[calc(100vh-80px)] bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-xl shadow-2xl flex flex-col overflow-hidden";

  return (
    <aside
      className={containerClass}
      role="dialog"
      aria-modal="false"
      aria-label="Incident Investigation Details"
    >
      <div className="flex items-start justify-between gap-3 px-4 py-3.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] shrink-0">
        <div className="min-w-0">
          {incident && (
            <div className="flex flex-wrap items-center gap-2 mb-1.5">
              <span
                className="text-[11px] font-semibold px-2 py-0.5 rounded"
                style={{ color: sev.color, backgroundColor: sev.bg, border: `1px solid ${sev.bd}` }}
              >
                {incident.severity}
              </span>
              <span className="text-xs font-mono tabular-nums font-semibold text-[var(--text-primary)]">
                Score {incident.risk_score}/100
              </span>
            </div>
          )}
          <h2 className="text-sm font-semibold text-[var(--text-primary)] leading-snug break-words">
            {incident ? incident.title : "Incident Investigation"}
          </h2>
          {incident && (
            <p className="text-[11px] text-[var(--text-muted)] mt-1 font-mono break-all">
              {incident.incident_id} · v{incident.ruleset_version} · {incident.status}
            </p>
          )}
        </div>
        <button
          ref={closeBtnRef}
          type="button"
          onClick={onClose}
          className="text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] shrink-0"
        >
          Close
        </button>
      </div>

      <div className="p-4 overflow-y-auto overscroll-contain space-y-4 text-xs flex-1 min-h-0">
        {isLoading && <p className="text-sm text-[var(--accent)]" role="status">Loading linked evidence…</p>}

        {error && (
          <div role="alert" className="bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)] text-xs p-3 rounded-md">
            {error}
          </div>
        )}

        {incident && !isLoading && (
          <>
            {/* 2 & 3. Source, Target, Scope & Timestamps */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-lg p-3">
                <div className="flex items-center justify-between gap-1.5">
                  <div className="text-[11px] text-[var(--text-muted)]">Source IP</div>
                  <CopyButton
                    value={srcIp}
                    label="Copy IP"
                    ariaLabel={srcIp ? `Copy source IP ${srcIp}` : "Copy source IP unavailable"}
                  />
                </div>
                <div className="font-mono text-[var(--text-primary)] mt-1 break-all">{srcIp || "—"}</div>
                {srcIp && typeof onFilterByIp === "function" && (
                  <button
                    type="button"
                    onClick={() => onFilterByIp(isIpFilterActive ? "" : srcIp)}
                    aria-pressed={isIpFilterActive}
                    className={`mt-2 text-[11px] font-medium px-2.5 py-1 min-h-[28px] rounded border transition-colors ${
                      isIpFilterActive
                        ? "bg-[var(--bg-selected)] border-[var(--accent)] text-[var(--text-primary)]"
                        : "bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {isIpFilterActive ? "Clear IP filter" : "Filter by IP"}
                  </button>
                )}
                {incident.is_multi_category_source && (
                  <div className="text-[10px] mt-1.5" style={{ color: "var(--sev-high)" }}>
                    Multi-category source (NAT/proxy)
                  </div>
                )}
              </div>

              <div className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-lg p-3">
                <div className="text-[11px] text-[var(--text-muted)]">Target Service</div>
                <div className="font-mono text-[var(--text-primary)] mt-1 break-all">{incident.target_service}</div>
                <div className="text-[11px] text-[var(--text-muted)] mt-1.5 truncate">
                  User: {incident.reported_user ? `${incident.reported_user} (unverified)` : "absent"}
                </div>
              </div>

              <div className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-lg p-3">
                <div className="text-[11px] text-[var(--text-muted)]">Correlated Scope</div>
                <div className="text-[var(--text-primary)] font-mono tabular-nums mt-1">
                  {incident.event_count} event{incident.event_count === 1 ? "" : "s"} · {incident.distinct_paths} path
                  {incident.distinct_paths === 1 ? "" : "s"}
                </div>
              </div>

              <div className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-lg p-3">
                <div className="text-[11px] text-[var(--text-muted)]">Window (UTC)</div>
                <div className="font-mono tabular-nums text-[11px] text-[var(--text-primary)] mt-1">
                  {formatUtcShort(incident.first_seen_utc)}
                </div>
                {incident.last_seen_utc && incident.last_seen_utc !== incident.first_seen_utc && (
                  <div className="font-mono tabular-nums text-[10px] text-[var(--text-muted)] mt-0.5">
                    to {formatUtcShort(incident.last_seen_utc)}
                  </div>
                )}
              </div>
            </div>

            {/* 4. Explainable Risk Score Breakdown */}
            <div className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-lg p-3.5">
              <div className="flex items-center justify-between gap-2 mb-3">
                <h3 className="text-[11px] font-semibold text-[var(--text-primary)]">
                  Explainable Risk Score Breakdown
                </h3>
                <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                  Total {incident.risk_score}/100
                </span>
              </div>
              <div className="space-y-3">
                {SCORE_FACTORS.map(({ key, label, max, help }) => {
                  const val = incident.score_breakdown?.[key] ?? 0;
                  const pct = Math.min(100, Math.round((val / max) * 100));
                  return (
                    <div key={key}>
                      <div className="flex justify-between text-[11px] text-[var(--text-primary)] mb-1">
                        <span className="font-medium">{label}</span>
                        <span className="font-mono tabular-nums">
                          {val} / {max}
                        </span>
                      </div>
                      <div className="h-1.5 bg-[var(--bg-ground)] rounded-full overflow-hidden">
                        <div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${pct}%` }} />
                      </div>
                      {key === "base_weight" && driving.rules.length > 0 && (
                        <p className="text-[11px] text-[var(--text-secondary)] mt-1 font-mono">
                          {driving.rules.length > 1
                            ? `Driving rules (tied at ${driving.weight}): ${driving.rules.join(", ")}`
                            : `Driving rule: ${driving.rules[0]} (rule weight ${driving.weight})`}
                        </p>
                      )}
                      <p className="text-[11px] text-[var(--text-muted)] mt-0.5 leading-snug">{help}</p>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 5. Recommended Operator Action */}
            <div className="bg-[var(--ok-bg)] border border-[var(--ok-bd)] rounded-lg p-3">
              <div className="text-[11px] font-semibold mb-1" style={{ color: "var(--ok)" }}>
                Operator Guidance (Recommended Action)
              </div>
              <p className="text-xs text-[var(--text-primary)] leading-relaxed">{incident.recommended_action}</p>
            </div>

            {/* 6. Matched Detection Rules (grouped aggregates) */}
            <div>
              <h3 className="text-[11px] font-semibold text-[var(--text-primary)] mb-2">
                Matched Detection Rules ({incident.rule_hits?.length ?? 0} total hit
                {(incident.rule_hits?.length ?? 0) === 1 ? "" : "s"})
              </h3>
              <div className="space-y-2">
                {groupedHits.map(({ key, isAggregate, hit, count, spans }) => {
                  const displaySpan = isAggregate ? spans[spans.length - 1] : hit.matched_span;
                  return (
                    <div key={key} className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-md p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-[var(--accent)]">{hit.rule_id}</span>
                          <span className="text-[var(--text-muted)]">v{hit.rule_version}</span>
                          <span className="text-[var(--text-muted)]">
                            field: <code className="text-[var(--text-primary)]">{hit.matched_field}</code>
                          </span>
                          {isAggregate && count > 1 && (
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-secondary)]">
                              {count} window hits grouped
                            </span>
                          )}
                        </div>
                        <CopyButton
                          value={displaySpan}
                          label="Copy span"
                          ariaLabel={`Copy matched evidence for ${hit.rule_id}`}
                        />
                      </div>
                      <p className="text-[var(--text-secondary)] mb-1.5">{hit.explanation}</p>
                      <code className="block bg-[var(--bg-ground)] border border-[var(--border-hairline)] text-[var(--text-primary)] p-2 rounded font-mono text-[11px] break-all">
                        {displaySpan || "—"}
                      </code>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 7. Linked Original Log Evidence */}
            <div>
              <h3 className="text-[11px] font-semibold text-[var(--text-primary)] mb-2">
                Original Raw Log Evidence ({incident.events?.length ?? 0})
              </h3>
              <div className="space-y-2">
                {(incident.events || []).map((ev) => (
                  <div key={ev.event_id} className="bg-[var(--bg-subtle)] border border-[var(--border-hairline)] rounded-md p-2.5">
                    <div className="flex items-start justify-between gap-2 mb-1.5">
                      <div className="flex flex-wrap gap-x-3 gap-y-1 text-[var(--text-muted)] font-mono text-[11px] tabular-nums">
                        <span>line #{ev.line_number}</span>
                        <span>
                          {formatUtcShort(ev.timestamp_utc)}
                          {!ev.timestamp_parsed ? " (fallback)" : ""}
                        </span>
                        <span className="text-[var(--text-primary)] break-all">
                          {ev.method} {ev.normalized_path}
                        </span>
                        <span>status: {ev.status_code ?? "-"}</span>
                        <span>auth: {ev.auth_outcome}</span>
                        {ev.raw_line_truncated && (
                          <span className="font-sans font-semibold" style={{ color: "var(--sev-high)" }}>
                            Truncated ({ev.original_line_length} chars original)
                          </span>
                        )}
                      </div>
                      <CopyButton
                        value={ev.raw_line}
                        label="Copy log"
                        ariaLabel={`Copy raw log line ${ev.line_number}`}
                      />
                    </div>
                    <code className="block bg-[var(--bg-ground)] border border-[var(--border-hairline)] text-[var(--text-primary)] p-2 rounded font-mono text-[11px] break-all">
                      {ev.raw_line || "—"}
                    </code>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </aside>
  );
}
