import { useCallback, useEffect, useRef, useState } from "react";
import {
  getHealth,
  getIncidentDetails,
  getIncidents,
  getSeverityCounts,
  ingestLogFile,
} from "./api";
import IncidentModal from "./components/IncidentModal";

const SEVERITY_BADGE = {
  Critical: "bg-red-950 text-red-200 border-red-700",
  High: "bg-orange-950 text-orange-200 border-orange-700",
  Medium: "bg-amber-950 text-amber-200 border-amber-700",
  Low: "bg-slate-800 text-slate-200 border-slate-600",
};

const CATEGORIES = [
  { value: "", label: "All Categories" },
  { value: "sqli", label: "SQL Injection (RULE-001)" },
  { value: "xss", label: "XSS Probe (RULE-002)" },
  { value: "path_traversal", label: "Path Traversal (RULE-003)" },
  { value: "auth_failure_burst", label: "Auth Failure Burst (RULE-004A)" },
  { value: "auth_request_burst", label: "Auth Request Burst (RULE-004B)" },
  { value: "dir_scan", label: "Directory Scan (RULE-005)" },
];

const PAGE_LIMIT = 20;

function IncidentCard({ incident, onInspect }) {
  return (
    <article className="bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-lg p-5 transition-colors">
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-base font-semibold text-slate-100 truncate">
              {incident.title}
            </h3>
            {incident.is_multi_category_source && (
              <span
                className="text-[11px] px-2 py-0.5 rounded bg-amber-950/70 text-amber-300 border border-amber-800"
                title="Same source IP observed in multiple categories; may reflect shared NAT/proxy."
              >
                Multi-category IP
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1 font-mono break-all">
            Source IP: <span className="text-slate-200">{incident.src_ip}</span> · Service:{" "}
            <span className="text-slate-200">{incident.target_service}</span> · Last seen:{" "}
            <span className="text-slate-200">{incident.last_seen_utc}</span>
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="text-xs font-mono bg-slate-950 border border-slate-800 px-2.5 py-1 rounded text-cyan-300">
            Score {incident.risk_score}/100
          </span>
          <span
            className={`text-xs font-semibold px-2.5 py-1 rounded border ${
              SEVERITY_BADGE[incident.severity] || SEVERITY_BADGE.Low
            }`}
          >
            {incident.severity}
          </span>
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          <span>
            Events: <strong className="text-slate-100">{incident.event_count}</strong>
          </span>
          <span>
            Distinct paths: <strong className="text-slate-100">{incident.distinct_paths}</strong>
          </span>
          <span>
            Rules:{" "}
            <code className="text-cyan-400 font-mono">
              {(incident.rule_ids || []).join(", ")}
            </code>
          </span>
        </div>
        <button
          type="button"
          onClick={() => onInspect(incident.incident_id)}
          className="bg-cyan-600 hover:bg-cyan-500 text-white font-medium px-3 py-1.5 rounded-md transition-colors"
        >
          Inspect Evidence
        </button>
      </div>
    </article>
  );
}

export default function App() {
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState("");

  const [incidents, setIncidents] = useState([]);
  const [totalIncidents, setTotalIncidents] = useState(0);
  const [severityCounts, setSeverityCounts] = useState(null);
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [listError, setListError] = useState("");

  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");

  const [selectedFile, setSelectedFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [uploadError, setUploadError] = useState("");
  const fileInputRef = useRef(null);

  const [detailIncident, setDetailIncident] = useState(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState("");

  const loadDashboard = useCallback(async () => {
    try {
      const h = await getHealth();
      setHealth(h);
      setHealthError("");
    } catch (err) {
      setHealth(null);
      setHealthError(err.message || "Backend unavailable.");
    }

    try {
      const [listData, counts] = await Promise.all([
        getIncidents({ page, limit: PAGE_LIMIT, severity, category, q: appliedQuery }),
        getSeverityCounts(),
      ]);
      setIncidents(listData.items || []);
      setTotalIncidents(listData.total ?? 0);
      setSeverityCounts(counts);
      setListError("");
    } catch (err) {
      setIncidents([]);
      setTotalIncidents(0);
      setSeverityCounts(null);
      setListError(err.message || "Failed to load incidents.");
    } finally {
      setIsLoadingList(false);
    }
  }, [page, severity, category, appliedQuery]);

  const refreshDashboard = useCallback(async () => {
    setIsLoadingList(true);
    setListError("");
    await loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) void loadDashboard();
    });
    return () => {
      cancelled = true;
    };
  }, [loadDashboard]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!selectedFile) {
      setUploadError("Please select a .log, .txt, or .jsonl file first.");
      return;
    }
    setIsUploading(true);
    setUploadError("");
    setUploadResult(null);

    try {
      const res = await ingestLogFile(selectedFile);
      setUploadResult(res);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      setPage(1);
      await refreshDashboard();
    } catch (err) {
      setUploadError(err.message || "Upload failed.");
    } finally {
      setIsUploading(false);
    }
  };

  const handleInspect = async (incidentId) => {
    setIsLoadingDetail(true);
    setDetailError("");
    setDetailIncident(null);
    try {
      const details = await getIncidentDetails(incidentId);
      setDetailIncident(details);
    } catch (err) {
      setDetailError(err.message || "Failed to load incident details.");
    } finally {
      setIsLoadingDetail(false);
    }
  };

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setAppliedQuery(searchInput);
  };

  const totalPages = Math.max(1, Math.ceil(totalIncidents / PAGE_LIMIT));

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        {/* Header */}
        <header className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-5">
          <div>
            <h1 className="text-2xl sm:text-3xl font-bold text-cyan-400 tracking-tight">
              Evidence-Driven Log IDS
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Deterministic Rule Detection, Temporal Correlation &amp; Investigation Dashboard
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {health ? (
              <span className="inline-flex items-center gap-2 text-xs bg-emerald-950/60 text-emerald-300 border border-emerald-800 px-3 py-1.5 rounded-full">
                <span className="w-2 h-2 rounded-full bg-emerald-400" />
                API Online · DB OK · Ruleset v{health.ruleset_version}
              </span>
            ) : (
              <span className="inline-flex items-center gap-2 text-xs bg-red-950/60 text-red-300 border border-red-800 px-3 py-1.5 rounded-full">
                <span className="w-2 h-2 rounded-full bg-red-400" />
                {healthError || "Backend Offline"}
              </span>
            )}
            <button
              type="button"
              onClick={refreshDashboard}
              disabled={isLoadingList}
              className="text-sm bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-100 px-3.5 py-1.5 rounded-md border border-slate-700 transition-colors"
            >
              {isLoadingList ? "Refreshing..." : "Refresh"}
            </button>
          </div>
        </header>

        {/* Real Severity Statistics */}
        <section aria-label="Incident Summary" className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Matching Incidents</div>
            <div className="text-2xl font-bold text-slate-100 mt-1 font-mono">
              {severityCounts ? totalIncidents : "—"}
            </div>
          </div>
          {["Critical", "High", "Medium", "Low"].map((sev) => (
            <div key={sev} className="bg-slate-900 border border-slate-800 rounded-lg p-4">
              <div className="text-xs text-slate-400">{sev}</div>
              <div className="text-2xl font-bold text-slate-100 mt-1 font-mono">
                {severityCounts ? severityCounts[sev] : "—"}
              </div>
            </div>
          ))}
        </section>

        {/* Log Ingestion */}
        <section className="bg-slate-900 border border-slate-800 rounded-lg p-5">
          <h2 className="text-base font-semibold text-slate-100 mb-3">Log Ingestion</h2>
          <form onSubmit={handleUpload} className="flex flex-col sm:flex-row sm:items-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,.jsonl"
              onChange={(e) => {
                setSelectedFile(e.target.files?.[0] || null);
                setUploadError("");
              }}
              className="block w-full text-sm text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-medium file:bg-cyan-600 file:text-white hover:file:bg-cyan-500"
            />
            <button
              type="submit"
              disabled={isUploading}
              className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-sm font-medium px-5 py-2.5 rounded-md shrink-0 transition-colors"
            >
              {isUploading ? "Ingesting..." : "Ingest Log File"}
            </button>
          </form>
          <p className="text-xs text-slate-400 mt-2">
            Supported formats: Apache Combined, Nginx access logs, structured JSONL (max 10 MB).
          </p>

          {uploadError && (
            <div className="mt-3 bg-red-950/60 border border-red-800 text-red-200 text-sm p-3 rounded-md">
              {uploadError}
            </div>
          )}

          {uploadResult && (
            <div className="mt-3 space-y-2">
              <div className="bg-emerald-950/50 border border-emerald-800 text-emerald-200 text-sm p-3 rounded-md flex flex-wrap gap-x-4 gap-y-1">
                <span>
                  Status:{" "}
                  <strong>{uploadResult.deduplicated ? "Deduplicated (already ingested)" : "Ingested"}</strong>
                </span>
                <span>Parsed: {uploadResult.parsed_lines}/{uploadResult.total_lines}</span>
                <span>Skipped: {uploadResult.skipped_lines}</span>
                <span>Incidents: {uploadResult.incidents_created}</span>
              </div>
              {uploadResult.correlation_incomplete && (
                <div className="bg-amber-950/60 border border-amber-700 text-amber-200 text-sm p-3 rounded-md">
                  Warning: Correlation capacity limit reached ({uploadResult.correlation_overflow_count} key
                  evictions). Stateful burst detection for this batch may be incomplete.
                </div>
              )}
            </div>
          )}
        </section>

        {/* Filters */}
        <section className="bg-slate-900 border border-slate-800 rounded-lg p-4">
          <form onSubmit={handleSearchSubmit} className="flex flex-col md:flex-row gap-3">
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search by source IP, title, or target service..."
              className="flex-1 bg-slate-950 border border-slate-700 rounded-md px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
            />
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by severity"
              className="bg-slate-950 border border-slate-700 rounded-md px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by category"
              className="bg-slate-950 border border-slate-700 rounded-md px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {CATEGORIES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-sm px-4 py-2 rounded-md"
            >
              Search
            </button>
          </form>
        </section>

        {/* Incident List */}
        <section aria-label="Correlated Incidents" className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold text-slate-200">
              Correlated Incidents ({totalIncidents})
            </h2>
            <span className="text-xs text-slate-400">
              Page {page} of {totalPages}
            </span>
          </div>

          {listError && (
            <div className="bg-red-950/60 border border-red-800 text-red-200 text-sm p-4 rounded-md">
              {listError}
            </div>
          )}

          {!isLoadingList && !listError && incidents.length === 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-8 text-center text-sm text-slate-400">
              No incidents recorded for the current filters. Upload a log file above to begin analysis.
            </div>
          )}

          <div className="space-y-3">
            {incidents.map((inc) => (
              <IncidentCard key={inc.incident_id} incident={inc} onInspect={handleInspect} />
            ))}
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                disabled={page <= 1 || isLoadingList}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="text-sm bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 px-3 py-1.5 rounded-md"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages || isLoadingList}
                onClick={() => setPage((p) => p + 1)}
                className="text-sm bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 px-3 py-1.5 rounded-md"
              >
                Next
              </button>
            </div>
          )}
        </section>
      </div>

      <IncidentModal
        incident={detailIncident}
        isLoading={isLoadingDetail}
        error={detailError}
        onClose={() => {
          setDetailIncident(null);
          setDetailError("");
        }}
      />
    </div>
  );
}
