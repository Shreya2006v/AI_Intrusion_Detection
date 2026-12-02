const SEVERITY_BADGE = {
  Critical: "bg-red-950 text-red-200 border-red-700",
  High: "bg-orange-950 text-orange-200 border-orange-700",
  Medium: "bg-amber-950 text-amber-200 border-amber-700",
  Low: "bg-slate-800 text-slate-200 border-slate-600",
};

const SCORE_LABELS = [
  { key: "base_weight", label: "Rule Base Weight", max: 40 },
  { key: "frequency_factor", label: "Event Frequency", max: 25 },
  { key: "response_context_factor", label: "Response Context (200/302)", max: 5 },
  { key: "path_breadth_factor", label: "Path Breadth", max: 30 },
];

export default function IncidentModal({ incident, isLoading, error, onClose }) {
  if (!incident && !isLoading && !error) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Incident Investigation Details"
    >
      <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-4xl w-full max-h-[90vh] flex flex-col shadow-2xl">
        <div className="flex items-start justify-between gap-4 p-5 border-b border-slate-800">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              {incident ? incident.title : "Incident Investigation"}
            </h2>
            {incident && (
              <p className="text-xs text-slate-400 mt-1 font-mono">
                ID: {incident.incident_id} · Ruleset: {incident.ruleset_version} · Status: {incident.status}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-sm text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded-md border border-slate-700"
          >
            Close
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-6">
          {isLoading && <p className="text-sm text-cyan-400">Loading linked evidence...</p>}
          {error && (
            <div className="bg-red-950/60 border border-red-800 text-red-200 text-sm p-3 rounded-md">
              {error}
            </div>
          )}

          {incident && !isLoading && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs text-slate-400">Source IP</div>
                  <div className="font-mono text-slate-100 mt-0.5">{incident.src_ip}</div>
                  {incident.is_multi_category_source && (
                    <div className="text-[11px] text-amber-300 mt-1">
                      Multi-category source (may reflect NAT/proxy)
                    </div>
                  )}
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs text-slate-400">Target Service</div>
                  <div className="font-mono text-slate-100 mt-0.5">{incident.target_service}</div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    User: {incident.reported_user ? `${incident.reported_user} (unverified)` : "absent"}
                  </div>
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs text-slate-400">Risk Score</div>
                  <div className="flex items-center gap-2 mt-0.5">
                    <span className="text-lg font-bold text-slate-100">{incident.risk_score}/100</span>
                    <span className={`text-xs px-2 py-0.5 rounded border ${SEVERITY_BADGE[incident.severity] || SEVERITY_BADGE.Low}`}>
                      {incident.severity}
                    </span>
                  </div>
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs text-slate-400">Scope</div>
                  <div className="text-slate-100 mt-0.5">
                    {incident.event_count} event{incident.event_count === 1 ? "" : "s"} · {incident.distinct_paths} path{incident.distinct_paths === 1 ? "" : "s"}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1 font-mono">
                    {incident.first_seen_utc}
                  </div>
                </div>
              </div>

              <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-3">
                  Explainable Risk Score Breakdown
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {SCORE_LABELS.map(({ key, label, max }) => {
                    const val = incident.score_breakdown?.[key] ?? 0;
                    const pct = Math.min(100, Math.round((val / max) * 100));
                    return (
                      <div key={key}>
                        <div className="flex justify-between text-xs text-slate-300 mb-1">
                          <span>{label}</span>
                          <span className="font-mono">{val} / {max}</span>
                        </div>
                        <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                          <div className="h-full bg-cyan-500" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400 mb-1">
                  Recommended Operator Action
                </h3>
                <p className="text-sm text-slate-200">{incident.recommended_action}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                  Rule Matches ({incident.rule_hits?.length ?? 0})
                </h3>
                <div className="space-y-2">
                  {(incident.rule_hits || []).map((hit) => (
                    <div key={hit.hit_id} className="bg-slate-950/60 border border-slate-800 rounded-md p-3 text-xs">
                      <div className="flex flex-wrap items-center gap-2 mb-1">
                        <span className="font-mono font-semibold text-cyan-400">{hit.rule_id}</span>
                        <span className="text-slate-400">v{hit.rule_version}</span>
                        <span className="text-slate-400">field: <code className="text-slate-200">{hit.matched_field}</code></span>
                      </div>
                      <p className="text-slate-300 mb-1">{hit.explanation}</p>
                      <code className="block bg-black/70 text-amber-300 p-2 rounded font-mono break-all">
                        {hit.matched_span}
                      </code>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                  Linked Log Evidence ({incident.events?.length ?? 0})
                </h3>
                <div className="space-y-2">
                  {(incident.events || []).map((ev) => (
                    <div key={ev.event_id} className="bg-slate-950/60 border border-slate-800 rounded-md p-3 text-xs">
                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-slate-400 mb-1.5 font-mono">
                        <span>line #{ev.line_number}</span>
                        <span>{ev.timestamp_utc}{!ev.timestamp_parsed ? " (fallback)" : ""}</span>
                        <span>{ev.method} {ev.normalized_path}</span>
                        <span>status: {ev.status_code ?? "-"}</span>
                        <span>auth: {ev.auth_outcome}</span>
                        {ev.raw_line_truncated && (
                          <span className="text-amber-300 font-sans font-semibold">
                            Truncated ({ev.original_line_length} chars original)
                          </span>
                        )}
                      </div>
                      <code className="block bg-black/80 text-emerald-400 p-2 rounded font-mono break-all">
                        {ev.raw_line}
                      </code>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
