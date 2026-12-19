import { useEffect, useRef } from "react";

const SEVERITY_TOKEN = {
  Critical: { color: "var(--sev-critical)", bg: "var(--sev-critical-bg)", bd: "var(--sev-critical-bd)" },
  High: { color: "var(--sev-high)", bg: "var(--sev-high-bg)", bd: "var(--sev-high-bd)" },
  Medium: { color: "var(--sev-medium)", bg: "var(--sev-medium-bg)", bd: "var(--sev-medium-bd)" },
  Low: { color: "var(--sev-low)", bg: "var(--sev-low-bg)", bd: "var(--sev-low-bd)" },
};

const CATEGORY_LABELS = {
  sqli: "SQL Injection",
  xss: "XSS Probe",
  path_traversal: "Path Traversal",
  auth_failure_burst: "Auth Failure Burst",
  auth_request_burst: "Auth Request Burst",
  dir_scan: "Directory Scan",
};

function formatUtcShort(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace(/(\.\d+)?(\+00:00|Z)$/i, "Z");
}

export default function IncidentQueue({
  isOpen,
  variant = "drawer",
  incidents,
  totalIncidents,
  isLoading,
  error,
  selectedId,
  recentIngestionId = null,
  hasActiveFilters,
  page,
  totalPages,
  onSelectIncident,
  onClose,
  onResetFilters,
  onPageChange,
}) {
  const activeRowRef = useRef(null);
  const isDocked = variant === "docked";

  useEffect(() => {
    if (!isOpen || isDocked) return;
    const onKeyDown = (e) => {
      if (e.key !== "Escape") return;
      // Yield to any open inspector/ingest dialog so Escape dismisses top layer first.
      if (document.querySelector('[role="dialog"]')) return;
      onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isOpen, isDocked, onClose]);

  useEffect(() => {
    if (isOpen && selectedId && activeRowRef.current) {
      activeRowRef.current.scrollIntoView({ block: "nearest" });
    }
  }, [isOpen, selectedId]);

  if (!isOpen && !isDocked) return null;

  const containerClass = isDocked
    ? "bg-[var(--bg-surface)] lg:border-r border-[var(--border-hairline)] flex flex-col min-h-0 h-full"
    : "fixed z-30 left-3 right-3 bottom-3 max-h-[56vh] lg:right-auto lg:top-16 lg:left-5 lg:bottom-28 lg:w-[348px] lg:max-h-none bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-xl shadow-2xl flex flex-col overflow-hidden";

  return (
    <aside
      id="incident-queue-drawer"
      aria-label="Incident Queue"
      className={containerClass}
    >
      <div className="flex items-center justify-between gap-2 px-3.5 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <h2 className="text-xs font-semibold text-[var(--text-primary)] truncate">
            Incident Queue
          </h2>
          <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
            ({totalIncidents})
          </span>
        </div>
        {!isDocked && (
          <button
            type="button"
            onClick={onClose}
            className="text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] px-2.5 py-1 rounded-md border border-[var(--border-strong)] transition-colors"
          >
            Close
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto overscroll-contain divide-y divide-[var(--border-hairline)]">
        {isLoading && (
          <div className="p-3.5 space-y-2.5" role="status" aria-label="Loading incident queue">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-14 rounded-md bg-[var(--bg-subtle)]" />
            ))}
          </div>
        )}

        {!isLoading && error && (
          <div role="alert" className="m-3 p-3 rounded-md bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)] text-xs">
            {error}
          </div>
        )}

        {!isLoading && !error && incidents.length === 0 && (
          <div className="p-6 text-center space-y-2.5 text-xs text-[var(--text-secondary)]">
            <p>
              {hasActiveFilters
                ? "No incidents match the current filters."
                : "No incidents recorded yet."}
            </p>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={onResetFilters}
                className="px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium transition-colors"
              >
                Clear Filters
              </button>
            )}
          </div>
        )}

        {!isLoading &&
          !error &&
          incidents.map((inc) => {
            const isSelected = selectedId === inc.incident_id;
            const isRecent = Boolean(recentIngestionId && inc.ingestion_id === recentIngestionId);
            const sev = SEVERITY_TOKEN[inc.severity] || SEVERITY_TOKEN.Low;
            const displayLabel = CATEGORY_LABELS[inc.category] || inc.title;
            return (
              <button
                key={inc.incident_id}
                ref={isSelected ? activeRowRef : null}
                type="button"
                aria-selected={isSelected}
                onClick={() => onSelectIncident(inc.incident_id)}
                className={`w-full text-left px-3.5 py-3 min-h-[44px] transition-colors ${
                  isSelected ? "bg-[var(--bg-selected)]" : "hover:bg-[var(--bg-hover)]"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{ backgroundColor: sev.color }}
                      aria-hidden="true"
                    />
                    <span
                      className="text-[10px] font-semibold px-1.5 py-0.5 rounded shrink-0"
                      style={{ color: sev.color, backgroundColor: sev.bg, border: `1px solid ${sev.bd}` }}
                    >
                      {inc.severity}
                    </span>
                    <span className="text-xs font-medium text-[var(--text-primary)] truncate">
                      {displayLabel}
                    </span>
                    {isRecent && (
                      <span
                        className="text-[10px] font-medium px-1.5 py-0.5 rounded border border-[var(--accent)] text-[var(--accent)] bg-[var(--bg-selected)] shrink-0"
                        title="Created in the most recent ingestion"
                      >
                        New
                      </span>
                    )}
                  </div>
                  <span
                    className="text-xs font-mono tabular-nums font-semibold text-[var(--text-primary)] shrink-0"
                    title={`${inc.severity} · Score ${inc.risk_score}/100`}
                  >
                    {inc.risk_score}
                  </span>
                </div>

                <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                  <span className="truncate">
                    {inc.src_ip} → {inc.target_service}
                  </span>
                  <span className="shrink-0">{formatUtcShort(inc.last_seen_utc)}</span>
                </div>
              </button>
            );
          })}
      </div>

      {totalPages > 1 && (
        <div className="px-3.5 py-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] flex items-center justify-between gap-2 text-xs shrink-0">
          <span className="font-mono tabular-nums text-[var(--text-muted)]">
            Page {page} of {totalPages}
          </span>
          <div className="inline-flex items-center gap-1.5">
            <button
              type="button"
              disabled={page <= 1 || isLoading}
              onClick={() => onPageChange(Math.max(1, page - 1))}
              className="px-2.5 py-1 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] disabled:opacity-40"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={page >= totalPages || isLoading}
              onClick={() => onPageChange(page + 1)}
              className="px-2.5 py-1 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}
