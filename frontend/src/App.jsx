import { Component, Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import {
  allowDevice,
  getDevices,
  getHealth,
  getIncidentDetails,
  getIncidents,
  getSeverityCounts,
  ingestLogFile,
  removeDevice,
  revokeDevice,
  scanDevices,
  trustAllDevices,
} from "./api";
import IncidentModal from "./components/IncidentModal";
import IncidentQueue from "./components/IncidentQueue";

const ThreatUniverse3D = lazy(() => import("./components/ThreatUniverse3D"));

class UniverseErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="w-full h-full grid place-items-center bg-[var(--bg-ground)] text-[var(--text-secondary)] p-6 text-center"
        >
          <div className="max-w-sm space-y-3 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-xl p-5 shadow-lg">
            <p className="text-sm font-medium text-[var(--text-primary)]">
              Unable to load the 3D threat environment.
            </p>
            <p className="text-xs text-[var(--text-muted)]">
              A 3D chunk or WebGL initialization error occurred. Reload to retry.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="px-3 py-1.5 text-xs font-medium rounded-md border border-[var(--border-strong)] bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)]"
            >
              Reload Workspace
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function UniverseLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="w-full h-full grid place-items-center bg-[var(--bg-ground)] text-[var(--text-secondary)]"
    >
      <div className="flex items-center gap-2.5 px-3.5 py-2 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-xs font-mono">
        <span className="w-2 h-2 rounded-full bg-[var(--accent)] animate-pulse" aria-hidden="true" />
        <span>Loading 3D threat environment…</span>
      </div>
    </div>
  );
}

const CATEGORIES = [
  { value: "", label: "All Categories" },
  { value: "sqli", label: "SQL Injection (RULE-001)" },
  { value: "xss", label: "XSS Probe (RULE-002)" },
  { value: "path_traversal", label: "Path Traversal (RULE-003)" },
  { value: "auth_failure_burst", label: "Auth Failure Burst (RULE-004A)" },
  { value: "auth_request_burst", label: "Auth Request Burst (RULE-004B)" },
  { value: "dir_scan", label: "Directory Scan (RULE-005)" },
];

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"];
const SEVERITY_DOT = {
  Critical: "var(--sev-critical)",
  High: "var(--sev-high)",
  Medium: "var(--sev-medium)",
  Low: "var(--sev-low)",
};

const PAGE_LIMIT = 20;
const THEME_STORAGE_KEY = "ids-theme";
const THEME_OPTIONS = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

const SEVERITY_CARD_TOKEN = {
  Critical: { color: "var(--sev-critical)", bg: "var(--sev-critical-bg)", bd: "var(--sev-critical-bd)" },
  High: { color: "var(--sev-high)", bg: "var(--sev-high-bg)", bd: "var(--sev-high-bd)" },
  Medium: { color: "var(--sev-medium)", bg: "var(--sev-medium-bg)", bd: "var(--sev-medium-bd)" },
  Low: { color: "var(--sev-low)", bg: "var(--sev-low-bg)", bd: "var(--sev-low-bd)" },
};

function formatUtcShort(ts) {
  if (!ts) return "—";
  return ts.replace("T", " ").replace(/(\.\d+)?(\+00:00|Z)$/i, "Z");
}

function getInitialTheme() {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") return saved;
  } catch {
    // Ignore storage access errors in restricted contexts.
  }
  return "system";
}

function resolveThemeValue(theme) {
  if (theme === "light" || theme === "dark") return theme;
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  return "dark";
}

export default function App() {
  const [theme, setTheme] = useState(getInitialTheme);
  const [resolvedTheme, setResolvedTheme] = useState(() => resolveThemeValue(getInitialTheme()));
  const [viewMode, setViewMode] = useState("workbench");

  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState("");

  const [incidents, setIncidents] = useState([]);
  const [totalIncidents, setTotalIncidents] = useState(0);
  const [severityCounts, setSeverityCounts] = useState(null);
  const [isLoadingSummary, setIsLoadingSummary] = useState(true);
  const [summaryError, setSummaryError] = useState("");
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [listError, setListError] = useState("");

  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");

  const [isIngestOpen, setIsIngestOpen] = useState(false);
  const [isDevicesOpen, setIsDevicesOpen] = useState(false);
  const [devices, setDevices] = useState([]);
  const [isQueueOpen, setIsQueueOpen] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [uploadError, setUploadError] = useState("");
  const [latestIngestion, setLatestIngestion] = useState(null);
  const fileInputRef = useRef(null);

  const [selectedId, setSelectedId] = useState(null);
  const [detailIncident, setDetailIncident] = useState(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [resetToken, setResetToken] = useState(0);

  const inspectReqIdRef = useRef(0);
  const searchInputRef = useRef(null);
  const ingestBtnRef = useRef(null);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const nextResolved = theme === "system" ? (mq.matches ? "dark" : "light") : theme;
      document.documentElement.dataset.theme = theme;
      document.documentElement.dataset.resolvedTheme = nextResolved;
      document.documentElement.style.colorScheme = nextResolved;
      setResolvedTheme(nextResolved);
    };
    apply();
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors.
    }
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [theme]);

  const loadSummary = useCallback(async () => {
    setIsLoadingSummary(true);
    try {
      const h = await getHealth();
      setHealth(h);
      setHealthError("");
    } catch (err) {
      setHealth(null);
      setHealthError(err.message || "Backend unavailable.");
    }

    try {
      const counts = await getSeverityCounts();
      setSeverityCounts(counts);
      setSummaryError("");
    } catch (err) {
      setSeverityCounts(null);
      setSummaryError(err.message || "Summary counts unavailable.");
    } finally {
      setIsLoadingSummary(false);
    }
  }, []);

  const loadIncidents = useCallback(
    async (signal) => {
      setIsLoadingList(true);
      try {
        const listData = await getIncidents({
          page,
          limit: PAGE_LIMIT,
          severity,
          category,
          q: appliedQuery,
          signal,
        });
        setIncidents(listData.items || []);
        setTotalIncidents(listData.total ?? 0);
        setListError("");
      } catch (err) {
        if (err && err.name === "AbortError") return;
        setIncidents([]);
        setTotalIncidents(0);
        setListError(err.message || "Failed to load incidents.");
      } finally {
        if (!signal?.aborted) {
          setIsLoadingList(false);
        }
      }
    },
    [page, severity, category, appliedQuery]
  );

  const loadDevices = useCallback(async () => {
    try {
      const list = await getDevices();
      if (Array.isArray(list)) setDevices(list);
    } catch {
      // Ignore transient polling failures
    }
  }, []);

  const refreshDashboard = useCallback(async () => {
    setListError("");
    await Promise.all([loadSummary(), loadIncidents(), loadDevices()]);
  }, [loadSummary, loadIncidents, loadDevices]);

  useEffect(() => {
    void loadDevices();
    const timer = setInterval(() => {
      void loadSummary();
      void loadIncidents();
      void loadDevices();
    }, 5000);
    return () => clearInterval(timer);
  }, [loadSummary, loadIncidents, loadDevices]);

  const handleAllowDevice = async (mac) => {
    await allowDevice(mac);
    await refreshDashboard();
  };

  const handleRevokeDevice = async (mac) => {
    await revokeDevice(mac);
    await loadDevices();
  };

  const handleTrustAllDevices = async () => {
    await trustAllDevices();
    await refreshDashboard();
  };

  const handleRemoveDevice = async (mac) => {
    await removeDevice(mac);
    await refreshDashboard();
  };

  const handleScanDevices = async () => {
    await scanDevices();
    await refreshDashboard();
  };

  useEffect(() => {
    let cancelled = false;
    Promise.resolve().then(() => {
      if (!cancelled) void loadSummary();
    });
    return () => {
      cancelled = true;
    };
  }, [loadSummary]);

  useEffect(() => {
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) void loadIncidents(controller.signal);
    });
    return () => {
      controller.abort();
    };
  }, [loadIncidents]);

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
      if (!res.deduplicated && res.incidents_created > 0 && res.ingestion_id) {
        setLatestIngestion({
          ingestionId: res.ingestion_id,
          incidentsCreated: res.incidents_created,
        });
      } else {
        setLatestIngestion(null);
      }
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

  const handleInspect = useCallback(async (incidentId) => {
    const reqId = ++inspectReqIdRef.current;
    setSelectedId(incidentId);
    setIsLoadingDetail(true);
    setDetailError("");
    setDetailIncident(null);
    if (typeof window !== "undefined" && window.innerWidth < 1024) {
      setIsQueueOpen(false);
    }
    try {
      const details = await getIncidentDetails(incidentId);
      if (reqId !== inspectReqIdRef.current) return;
      setDetailIncident(details);
    } catch (err) {
      if (reqId !== inspectReqIdRef.current) return;
      setDetailError(err.message || "Failed to load incident details.");
    } finally {
      if (reqId === inspectReqIdRef.current) {
        setIsLoadingDetail(false);
      }
    }
  }, []);

  const handleClearSelection = useCallback(() => {
    inspectReqIdRef.current += 1;
    setSelectedId(null);
    setDetailIncident(null);
    setDetailError("");
    setIsLoadingDetail(false);
  }, []);

  const handleResetView = useCallback(() => {
    handleClearSelection();
    setResetToken((n) => n + 1);
  }, [handleClearSelection]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setAppliedQuery(searchInput);
  };

  const handleResetFilters = () => {
    setSeverity("");
    setCategory("");
    setSearchInput("");
    setAppliedQuery("");
    setPage(1);
  };

  const handleFilterByIp = useCallback((ip) => {
    setPage(1);
    setSearchInput(ip);
    setAppliedQuery(ip);
  }, []);

  const closeIngestPanel = useCallback(() => {
    setIsIngestOpen(false);
    setTimeout(() => ingestBtnRef.current?.focus(), 0);
  }, []);

  useEffect(() => {
    if (!isIngestOpen) return;
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        closeIngestPanel();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [isIngestOpen, closeIngestPanel]);

  const hasActiveFilters = Boolean(severity || category || appliedQuery.trim());
  const totalAllSeverities = severityCounts
    ? SEVERITY_ORDER.reduce((sum, key) => sum + (severityCounts[key] ?? 0), 0)
    : null;
  const totalPages = Math.max(1, Math.ceil(totalIncidents / PAGE_LIMIT));
  const isHealthOk = Boolean(health && health.status === "ok" && health.db_ok);
  const isSpatial = viewMode === "spatial";

  return (
    <div
      className={`relative w-screen h-screen overflow-hidden bg-[var(--bg-ground)] text-[var(--text-primary)] ${
        isSpatial ? "" : "flex flex-col"
      }`}
    >
      {/* Compact Top Command Bar */}
      <header
        className={
          isSpatial
            ? "fixed top-0 left-0 right-0 z-20 px-3 sm:px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 pointer-events-none"
            : "z-20 shrink-0 px-3 sm:px-5 py-2.5 bg-[var(--bg-surface)] border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2"
        }
      >
        <div
          className={`flex items-center gap-2.5 ${
            isSpatial
              ? "pointer-events-auto bg-[var(--bg-surface)] border border-[var(--border-hairline)] rounded-lg px-3 py-1.5 shadow-sm"
              : ""
          }`}
        >
          <span
            className="w-5 h-5 rounded bg-[var(--text-primary)] text-[var(--bg-surface)] grid place-items-center shrink-0"
            aria-hidden="true"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </span>
          <h1 className="text-xs sm:text-sm font-semibold tracking-tight text-[var(--text-primary)] whitespace-nowrap">
            Evidence-Driven Log IDS
          </h1>
          <span className="hidden md:inline-block text-[11px] font-mono text-[var(--text-muted)] tabular-nums">
            · {totalIncidents} incident{totalIncidents === 1 ? "" : "s"}
          </span>
        </div>

        <div className={`${isSpatial ? "pointer-events-auto " : ""}flex flex-wrap items-center gap-2`}>
          {isHealthOk ? (
            <span
              className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2 sm:px-2.5 py-1 rounded-md bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-secondary)]"
              aria-label="Backend and database healthy"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--ok)]" aria-hidden="true" />
              <span className="sm:hidden">API OK</span>
              <span className="hidden sm:inline">API OK · DB OK · v{health.ruleset_version}</span>
            </span>
          ) : (
            <span
              className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded-md bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)]"
              aria-label="Backend health warning"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--err)]" aria-hidden="true" />
              {healthError || (health ? `API ${health.status}` : "Checking…")}
            </span>
          )}

          <div
            className="inline-flex p-0.5 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
            role="group"
            aria-label="Workspace view"
          >
            <button
              type="button"
              onClick={() => setViewMode("workbench")}
              aria-pressed={!isSpatial}
              className={`px-2 py-1 text-[11px] font-medium rounded-md transition-colors ${
                !isSpatial
                  ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              Workbench
            </button>
            <button
              type="button"
              onClick={() => setViewMode("spatial")}
              aria-pressed={isSpatial}
              className={`px-2 py-1 text-[11px] font-medium rounded-md transition-colors ${
                isSpatial
                  ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              Spatial 3D
            </button>
          </div>

          <div
            className="inline-flex p-0.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)]"
            role="group"
            aria-label="Color theme"
          >
            {THEME_OPTIONS.map((opt) => {
              const active = theme === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setTheme(opt.value)}
                  aria-pressed={active}
                  className={`px-2 py-1 text-[11px] font-medium rounded-md transition-colors ${
                    active
                      ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {isSpatial && (
            <button
              type="button"
              onClick={() => {
                setIsQueueOpen((v) => {
                  const next = !v;
                  if (next && typeof window !== "undefined" && window.innerWidth < 1024) {
                    handleClearSelection();
                  }
                  return next;
                });
              }}
              aria-expanded={isQueueOpen}
              aria-controls="incident-queue-drawer"
              className={`text-xs font-medium px-2.5 py-1.5 rounded-md border transition-colors whitespace-nowrap ${
                isQueueOpen
                  ? "bg-[var(--bg-selected)] border-[var(--accent)] text-[var(--text-primary)]"
                  : "bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border-[var(--border-strong)] text-[var(--text-primary)]"
              }`}
            >
              Queue
            </button>
          )}

          <button
            ref={ingestBtnRef}
            type="button"
            onClick={() => setIsIngestOpen((v) => !v)}
            aria-expanded={isIngestOpen}
            className="text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] transition-colors whitespace-nowrap"
          >
            Ingest Log
          </button>

          <button
            type="button"
            onClick={() => setIsDevicesOpen((v) => !v)}
            aria-expanded={isDevicesOpen}
            className="text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] transition-colors whitespace-nowrap flex items-center gap-1.5"
          >
            <span>Devices</span>
            {devices.some((d) => d.status === "untrusted") && (
              <span className="px-1.5 py-0.2 rounded-full text-[10px] font-bold bg-red-600 text-white">
                {devices.filter((d) => d.status === "untrusted").length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={refreshDashboard}
            disabled={isLoadingList}
            className="text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] disabled:opacity-45 text-[var(--text-primary)] px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] transition-colors whitespace-nowrap"
          >
            {isLoadingList ? "Syncing…" : "Refresh"}
          </button>

          {isSpatial && (
            <button
              type="button"
              onClick={handleResetView}
              className="text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] px-2.5 py-1.5 rounded-md border border-[var(--border-strong)] transition-colors whitespace-nowrap"
            >
              Reset View
            </button>
          )}
        </div>
      </header>

      {/* Primary Workspace: 2D Workbench (Default) vs Secondary Spatial 3D */}
      {isSpatial ? (
        <main className="w-full h-full" aria-label="3D Threat Investigation Environment">
          <UniverseErrorBoundary>
            <Suspense fallback={<UniverseLoadingFallback />}>
              <ThreatUniverse3D
                incidents={incidents}
                selectedId={selectedId}
                recentIngestionId={latestIngestion?.ingestionId || null}
                resolvedTheme={resolvedTheme}
                resetToken={resetToken}
                onSelectIncident={handleInspect}
                onClearSelection={handleClearSelection}
              />
            </Suspense>
          </UniverseErrorBoundary>
        </main>
      ) : (
        <main className="flex-1 min-h-0 flex flex-col bg-[var(--bg-ground)]" aria-label="Incident Investigation Workbench">
          {/* Triage & Filter Bar */}
          <section
            aria-label="Incident Triage Controls"
            className="shrink-0 px-3 sm:px-5 py-2.5 bg-[var(--bg-surface)] border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2.5"
          >
            <div className="flex flex-wrap items-center gap-2">
              <div
                className="inline-flex flex-wrap gap-1 p-1 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
                role="group"
                aria-label="Severity filter"
              >
                <button
                  type="button"
                  onClick={() => {
                    setSeverity("");
                    setPage(1);
                  }}
                  aria-pressed={severity === ""}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                    severity === ""
                      ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span>All</span>
                  <span className="font-mono tabular-nums text-[var(--text-muted)]">{totalAllSeverities ?? "—"}</span>
                </button>

                {SEVERITY_ORDER.map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => {
                      setSeverity(sev);
                      setPage(1);
                    }}
                    aria-pressed={severity === sev}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                      severity === sev
                        ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <span
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{ backgroundColor: SEVERITY_DOT[sev] }}
                      aria-hidden="true"
                    />
                    <span>{sev}</span>
                    <span className="font-mono tabular-nums text-[var(--text-muted)]">
                      {severityCounts ? severityCounts[sev] : "—"}
                    </span>
                  </button>
                ))}
              </div>

              {latestIngestion && (
                <div
                  role="status"
                  aria-live="polite"
                  className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg bg-[var(--bg-selected)] border border-[var(--accent)] text-xs text-[var(--text-primary)]"
                  title={`Ingestion ${latestIngestion.ingestionId}`}
                >
                  <span className="font-mono tabular-nums">
                    Latest ingest: {latestIngestion.incidentsCreated} new
                  </span>
                  <button
                    type="button"
                    onClick={() => setLatestIngestion(null)}
                    aria-label="Clear recent ingestion highlight"
                    className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] px-1.5 py-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)]"
                  >
                    Clear
                  </button>
                </div>
              )}
            </div>

            <form
              onSubmit={handleSearchSubmit}
              className="flex flex-wrap items-center gap-1.5 w-full lg:w-auto"
            >
              <input
                ref={searchInputRef}
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search IP, title, or service…"
                aria-label="Search incidents by source IP, title, or target service"
                autoComplete="off"
                spellCheck={false}
                className="flex-1 min-w-[160px] lg:w-56 bg-[var(--bg-subtle)] border border-[var(--border-strong)] rounded-md px-2.5 py-1 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
              />
              <select
                value={category}
                onChange={(e) => {
                  setCategory(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by category"
                className="bg-[var(--bg-subtle)] border border-[var(--border-strong)] rounded-md px-2 py-1 text-xs text-[var(--text-primary)]"
              >
                {CATEGORIES.map((c) => (
                  <option key={c.value} value={c.value}>
                    {c.label}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                className="bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[var(--text-primary)] text-xs font-medium px-2.5 py-1 rounded-md"
              >
                Search
              </button>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] border border-[var(--border-hairline)] text-[var(--text-secondary)] text-xs font-medium px-2.5 py-1 rounded-md"
                >
                  Reset
                </button>
              )}
            </form>
          </section>

          {/* Docked Master-Detail Split Body */}
          <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[400px_1fr]">
            {/* Left Docked Incident List */}
            <section
              aria-label="Incident List"
              className={`bg-[var(--bg-surface)] lg:border-r border-[var(--border-hairline)] flex flex-col min-h-0 ${
                selectedId || isLoadingDetail || detailError ? "hidden lg:flex" : "flex"
              }`}
            >
              <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] flex items-center justify-between gap-2 shrink-0">
                <h2 className="text-xs font-semibold text-[var(--text-primary)]">
                  Incidents{" "}
                  <span className="font-mono tabular-nums text-[var(--text-muted)]">({totalIncidents})</span>
                </h2>
                {totalPages > 1 && (
                  <div className="inline-flex items-center gap-1.5 text-xs">
                    <button
                      type="button"
                      disabled={page <= 1 || isLoadingList}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      className="px-2 py-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] disabled:opacity-40"
                    >
                      Prev
                    </button>
                    <span className="font-mono tabular-nums text-[var(--text-muted)]">
                      {page}/{totalPages}
                    </span>
                    <button
                      type="button"
                      disabled={page >= totalPages || isLoadingList}
                      onClick={() => setPage((p) => p + 1)}
                      className="px-2 py-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] disabled:opacity-40"
                    >
                      Next
                    </button>
                  </div>
                )}
              </div>

              <div className="flex-1 overflow-y-auto overscroll-contain divide-y divide-[var(--border-hairline)]">
                {isLoadingList && (
                  <div className="p-4 space-y-2.5" role="status" aria-label="Loading incidents">
                    {[0, 1, 2, 3].map((i) => (
                      <div key={i} className="h-14 rounded-md bg-[var(--bg-subtle)]" />
                    ))}
                  </div>
                )}

                {!isLoadingList && listError && (
                  <div role="alert" className="m-4 p-3 rounded-md bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)] text-xs">
                    {listError}
                  </div>
                )}

                {!isLoadingList && !listError && incidents.length === 0 && (
                  <div className="p-8 text-center space-y-3 text-xs text-[var(--text-secondary)]">
                    <p>
                      {hasActiveFilters
                        ? "No incidents match the current filters."
                        : "No incidents recorded yet. Ingest a log file to begin analysis."}
                    </p>
                    {hasActiveFilters ? (
                      <button
                        type="button"
                        onClick={handleResetFilters}
                        className="px-3 py-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] font-medium"
                      >
                        Clear Filters
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setIsIngestOpen(true)}
                        className="px-3 py-1.5 rounded-md bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-fg)] font-medium"
                      >
                        Ingest Log File
                      </button>
                    )}
                  </div>
                )}

                {!isLoadingList &&
                  !listError &&
                  incidents.map((inc) => {
                    const isSelected = selectedId === inc.incident_id;
                    const isRecent = Boolean(latestIngestion?.ingestionId && inc.ingestion_id === latestIngestion.ingestionId);
                    const sev = SEVERITY_CARD_TOKEN[inc.severity] || SEVERITY_CARD_TOKEN.Low;
                    return (
                      <button
                        key={inc.incident_id}
                        type="button"
                        aria-selected={isSelected}
                        onClick={() => handleInspect(inc.incident_id)}
                        className={`w-full text-left px-4 py-3 transition-colors ${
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
                              {inc.title}
                            </span>
                            {isRecent && (
                              <span className="text-[10px] font-medium px-1.5 py-0.5 rounded border border-[var(--accent)] text-[var(--accent)] bg-[var(--bg-selected)] shrink-0">
                                New
                              </span>
                            )}
                          </div>
                          <span className="text-xs font-mono tabular-nums font-semibold text-[var(--text-primary)] shrink-0">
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
            </section>

            {/* Right Pane: Docked Forensic Inspector or Investigation Overview */}
            {selectedId || isLoadingDetail || detailError ? (
              <div className="min-h-0 h-full overflow-hidden">
                <IncidentModal
                  variant="docked"
                  incident={detailIncident}
                  isLoading={isLoadingDetail}
                  error={detailError}
                  activeIpQuery={appliedQuery}
                  onFilterByIp={handleFilterByIp}
                  onClose={handleClearSelection}
                />
              </div>
            ) : (
            <section
              aria-label="Investigation Overview"
              className="min-h-0 overflow-y-auto overscroll-contain p-4 sm:p-6 hidden lg:block"
            >
                <div className="max-w-3xl space-y-5">
                  <div>
                    <h2 className="text-base font-semibold text-[var(--text-primary)]">
                      Investigation Overview
                    </h2>
                    <p className="text-xs text-[var(--text-secondary)] mt-1">
                      Select an incident from the list to inspect deterministic rule matches, risk-score factors, and preserved raw log evidence.
                    </p>
                  </div>

                  {/* Real Severity Distribution */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold text-[var(--text-primary)]">
                        Recorded Severity Distribution
                      </h3>
                      {isLoadingSummary && (
                        <span className="text-[11px] text-[var(--text-muted)]" role="status">
                          Loading summary…
                        </span>
                      )}
                      {!isLoadingSummary && summaryError && (
                        <span className="text-[11px] text-[var(--err)]" role="alert">
                          {summaryError}
                        </span>
                      )}
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                      {SEVERITY_ORDER.map((sev) => {
                        const tok = SEVERITY_CARD_TOKEN[sev];
                        const count = severityCounts ? severityCounts[sev] : "—";
                        return (
                          <button
                            key={sev}
                            type="button"
                            onClick={() => {
                              setSeverity(sev);
                              setPage(1);
                            }}
                            className="text-left p-3 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] hover:border-[var(--border-strong)] transition-colors"
                          >
                            <div className="flex items-center gap-1.5">
                              <span
                                className="w-2 h-2 rounded-full shrink-0"
                                style={{ backgroundColor: tok.color }}
                                aria-hidden="true"
                              />
                              <span className="text-xs font-medium text-[var(--text-secondary)]">{sev}</span>
                            </div>
                            <div className="text-xl font-semibold font-mono tabular-nums text-[var(--text-primary)] mt-1">
                              {count}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* System & Ruleset Status */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="p-3.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] space-y-1">
                      <div className="text-[11px] text-[var(--text-muted)]">System & Ruleset</div>
                      <div className="text-xs font-mono text-[var(--text-primary)]">
                        {isHealthOk
                          ? `API OK · DB OK · Ruleset v${health.ruleset_version}`
                          : healthError || "Checking backend status…"}
                      </div>
                    </div>
                    <div className="p-3.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] space-y-1">
                      <div className="text-[11px] text-[var(--text-muted)]">Session Ingestion</div>
                      <div className="text-xs font-mono text-[var(--text-primary)]">
                        {latestIngestion
                          ? `${latestIngestion.incidentsCreated} new incident(s) in latest upload`
                          : "No new-incident upload in current session"}
                      </div>
                    </div>
                  </div>
                </div>
            </section>
            )}
          </div>
        </main>
      )}

      {/* Collapsible Log Ingestion Panel */}
      {isIngestOpen && (
        <section
          aria-label="Log Ingestion"
          className="fixed top-14 right-3 sm:right-5 left-3 sm:left-auto z-30 sm:w-[440px] bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-xl p-4 shadow-2xl space-y-3"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Log Ingestion</h2>
            <button
              type="button"
              onClick={closeIngestPanel}
              className="text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] px-2 py-1 rounded border border-[var(--border-hairline)]"
            >
              Close
            </button>
          </div>
          <form onSubmit={handleUpload} className="space-y-2.5">
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,.jsonl"
              aria-label="Choose log file"
              onChange={(e) => {
                setSelectedFile(e.target.files?.[0] || null);
                setUploadError("");
              }}
              className="block w-full text-xs text-[var(--text-secondary)] file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-[var(--accent)] file:text-[var(--accent-fg)] hover:file:bg-[var(--accent-hover)]"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] text-[var(--text-muted)]">Apache, Nginx, JSONL (max 10 MB)</span>
              <button
                type="submit"
                disabled={isUploading}
                className="bg-[var(--accent)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-[var(--accent-fg)] text-xs font-medium px-3.5 py-1.5 rounded-md transition-colors"
              >
                {isUploading ? "Ingesting…" : "Ingest Log File"}
              </button>
            </div>
          </form>

          {uploadError && (
            <div className="bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)] text-xs p-2.5 rounded-md">
              {uploadError}
            </div>
          )}

          {uploadResult && (
            <div className="space-y-2">
              <div className="bg-[var(--ok-bg)] border border-[var(--ok-bd)] text-[var(--ok)] text-xs p-2.5 rounded-md flex flex-wrap gap-x-3 gap-y-1">
                <span>
                  Status:{" "}
                  <strong>{uploadResult.deduplicated ? "Deduplicated (already ingested)" : "Ingested"}</strong>
                </span>
                <span className="font-mono tabular-nums">
                  Parsed: {uploadResult.parsed_lines}/{uploadResult.total_lines}
                </span>
                <span className="font-mono tabular-nums">Skipped: {uploadResult.skipped_lines}</span>
                <span className="font-mono tabular-nums">Incidents: {uploadResult.incidents_created}</span>
              </div>
              {uploadResult.correlation_incomplete && (
                <div className="bg-[var(--sev-high-bg)] border border-[var(--sev-high-bd)] text-[var(--sev-high)] text-xs p-2.5 rounded-md">
                  Warning: Correlation capacity limit reached ({uploadResult.correlation_overflow_count} key evictions).
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Spatial-only Status Toast & Floating Triage Dock */}
      {isSpatial && (listError || (!isLoadingList && incidents.length === 0)) && (
        <div className="fixed top-16 left-1/2 -translate-x-1/2 z-20 max-w-md w-[90%] pointer-events-auto">
          {listError ? (
            <div className="bg-[var(--err-bg)] border border-[var(--err-bd)] text-[var(--err)] text-xs px-3.5 py-2.5 rounded-lg shadow-lg">
              {listError}
            </div>
          ) : (
            <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-secondary)] text-xs px-3.5 py-2.5 rounded-lg shadow-lg flex items-center justify-between gap-3">
              <span>
                {hasActiveFilters
                  ? "No incidents match the current filters."
                  : "No incidents recorded yet. Use Ingest Log to analyze a log file."}
              </span>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="text-xs font-medium px-2 py-1 rounded border border-[var(--border-strong)] text-[var(--text-primary)] shrink-0"
                >
                  Clear
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* Bottom Triage Controls (Spatial 3D mode only) */}
      {isSpatial && (
      <section
        aria-label="Incident Triage Controls"
        className="fixed bottom-3 left-3 right-3 md:right-auto md:bottom-4 md:left-5 z-20 flex flex-col gap-2 pointer-events-none"
      >
        <div className="pointer-events-auto flex flex-wrap items-center gap-2">
          <div
            className="inline-flex flex-wrap gap-1 p-1 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] shadow-sm"
            role="group"
            aria-label="Severity filter"
          >
            <button
              type="button"
              onClick={() => {
                setSeverity("");
                setPage(1);
              }}
              aria-pressed={severity === ""}
              className={`px-2.5 py-1 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                severity === ""
                  ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <span>All</span>
              <span className="font-mono tabular-nums text-[var(--text-muted)]">{totalAllSeverities ?? "—"}</span>
            </button>

            {SEVERITY_ORDER.map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => {
                  setSeverity(sev);
                  setPage(1);
                }}
                aria-pressed={severity === sev}
                className={`px-2.5 py-1 rounded-md text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                  severity === sev
                    ? "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <span
                  className="w-2 h-2 rounded-full shrink-0"
                  style={{ backgroundColor: SEVERITY_DOT[sev] }}
                  aria-hidden="true"
                />
                <span>{sev}</span>
                <span className="font-mono tabular-nums text-[var(--text-muted)]">
                  {severityCounts ? severityCounts[sev] : "—"}
                </span>
              </button>
            ))}
          </div>

          {latestIngestion && (
            <div
              role="status"
              aria-live="polite"
              className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg bg-[var(--bg-surface)] border border-[var(--accent)] text-xs text-[var(--text-primary)]"
              title={`Ingestion ${latestIngestion.ingestionId}`}
            >
              <span className="font-mono tabular-nums">
                Latest ingest: {latestIngestion.incidentsCreated} new
              </span>
              <button
                type="button"
                onClick={() => setLatestIngestion(null)}
                aria-label="Clear recent ingestion highlight"
                className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] px-1.5 py-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-subtle)]"
              >
                Clear
              </button>
            </div>
          )}

          {totalPages > 1 && (
            <div className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-xs">
              <button
                type="button"
                disabled={page <= 1 || isLoadingList}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2 py-0.5 rounded border border-[var(--border-strong)] disabled:opacity-40"
              >
                Prev
              </button>
              <span className="font-mono tabular-nums text-[var(--text-secondary)] px-1">
                {page}/{totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages || isLoadingList}
                onClick={() => setPage((p) => p + 1)}
                className="px-2 py-0.5 rounded border border-[var(--border-strong)] disabled:opacity-40"
              >
                Next
              </button>
            </div>
          )}
        </div>

        <form
          onSubmit={handleSearchSubmit}
          className="pointer-events-auto flex flex-wrap items-center gap-1.5 p-1.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] shadow-sm md:max-w-[560px]"
        >
          <input
            ref={searchInputRef}
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search IP, title, or service…"
            aria-label="Search incidents by source IP, title, or target service"
            autoComplete="off"
            spellCheck={false}
            className="flex-1 min-w-[140px] bg-[var(--bg-subtle)] border border-[var(--border-strong)] rounded-md px-2.5 py-1 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
          />
          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by category"
            className="bg-[var(--bg-subtle)] border border-[var(--border-strong)] rounded-md px-2 py-1 text-xs text-[var(--text-primary)]"
          >
            {CATEGORIES.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[var(--text-primary)] text-xs font-medium px-2.5 py-1 rounded-md"
          >
            Search
          </button>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={handleResetFilters}
              className="bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] border border-[var(--border-hairline)] text-[var(--text-secondary)] text-xs font-medium px-2.5 py-1 rounded-md"
            >
              Reset
            </button>
          )}
        </form>
      </section>
      )}

      {/* Synchronized Incident Queue (Spatial 3D drawer) */}
      <IncidentQueue
        isOpen={isSpatial && isQueueOpen}
        incidents={incidents}
        totalIncidents={totalIncidents}
        isLoading={isLoadingList}
        error={listError}
        selectedId={selectedId}
        recentIngestionId={latestIngestion?.ingestionId || null}
        hasActiveFilters={hasActiveFilters}
        page={page}
        totalPages={totalPages}
        onSelectIncident={handleInspect}
        onClose={() => setIsQueueOpen(false)}
        onResetFilters={handleResetFilters}
        onPageChange={(nextPage) => setPage(nextPage)}
      />

      {/* Contextual Forensic Inspector (Spatial 3D drawer) */}
      {isSpatial && (
        <IncidentModal
          variant="drawer"
          incident={detailIncident}
          isLoading={isLoadingDetail}
          error={detailError}
          activeIpQuery={appliedQuery}
          onFilterByIp={handleFilterByIp}
          onClose={handleClearSelection}
        />
      )}

      {/* Wi-Fi / Hotspot Network Devices Modal */}
      {isDevicesOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Network Devices Access Control"
        >
          <div className="w-full max-w-2xl rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--border-hairline)]">
              <div>
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                  Network Devices (Wi-Fi / Hotspot Access Control)
                </h2>
                <p className="text-[11px] text-[var(--text-muted)] mt-0.5">
                  New devices detected by network_monitor.py trigger an intrusion until accepted.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleScanDevices}
                  className="text-xs font-medium bg-[var(--accent)] hover:opacity-90 text-white px-2.5 py-1 rounded-md"
                >
                  Scan Network
                </button>
                {devices.some((d) => d.status === "untrusted") && (
                  <button
                    type="button"
                    onClick={handleTrustAllDevices}
                    className="text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1 rounded-md"
                  >
                    Accept All Current
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setIsDevicesOpen(false)}
                  className="text-xs px-2.5 py-1 rounded-md border border-[var(--border-strong)] bg-[var(--bg-subtle)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)]"
                >
                  Close
                </button>
              </div>
            </div>

            <div className="max-h-[65vh] overflow-y-auto p-4 space-y-2.5">
              {devices.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)] italic py-6 text-center">
                  No devices reported yet. Run <code className="font-mono text-[var(--accent)]">network_monitor.py</code> as Administrator to monitor your Wi-Fi / Hotspot.
                </p>
              ) : (
                devices.map((dev) => {
                  const isUntrusted = dev.status === "untrusted";
                  return (
                    <div
                      key={dev.mac_address}
                      className={`flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border ${
                        isUntrusted
                          ? "border-red-500/60 bg-red-500/10"
                          : "border-[var(--border-hairline)] bg-[var(--bg-subtle)]"
                      }`}
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                              isUntrusted ? "bg-red-600 text-white" : "bg-emerald-600/20 text-emerald-400 border border-emerald-500/40"
                            }`}
                          >
                            {isUntrusted ? "New / Intrusion" : "Trusted"}
                          </span>
                          <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                            {dev.ip_address}
                          </span>
                          <span className="font-mono text-[11px] text-[var(--text-muted)]">
                            ({dev.mac_address})
                          </span>
                        </div>
                        <p className="text-[11px] text-[var(--text-muted)]">
                          Host: {dev.hostname || "Unknown Device"} · Last seen: {formatUtcShort(dev.last_seen)}
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        {isUntrusted ? (
                          <button
                            type="button"
                            onClick={() => handleAllowDevice(dev.mac_address)}
                            className="text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1 rounded-md"
                          >
                            Accept & Allow
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handleRevokeDevice(dev.mac_address)}
                            className="text-xs font-medium bg-[var(--bg-surface)] hover:bg-amber-600 hover:text-white border border-[var(--border-strong)] text-[var(--text-primary)] px-2.5 py-1 rounded-md"
                          >
                            Revoke
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleRemoveDevice(dev.mac_address)}
                          className="text-xs font-medium bg-red-600/15 hover:bg-red-600 text-red-400 hover:text-white border border-red-500/40 px-2.5 py-1 rounded-md"
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
