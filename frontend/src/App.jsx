import { useState, useEffect } from 'react'

const commonIntrusionTypes = [
  'SQL Injection',
  'Unauthorized Device Access',
  'Brute Force',
  'Cross-Site Scripting',
  'Port Scan',
]

const normalizeIntrusionType = (type = '') =>
  type.replace(/\s+detected$/i, '').trim().toLowerCase()

const mitigationGuidance = {
  'sql injection': 'Use prepared statements or parameterized queries so user input is handled as data, not combined into SQL commands. Review and fix the affected database code.',
  'cross-site scripting': 'Encode untrusted text before displaying it in a web page. Avoid rendering raw HTML, and sanitize input only when the app intentionally accepts HTML.',
  xss: 'Encode untrusted text before displaying it in a web page. Avoid rendering raw HTML, and sanitize input only when the app intentionally accepts HTML.',
  'brute force': 'Slow repeated login attempts with rate limits or temporary delays. Enable multi-factor authentication, and reset credentials if you confirm they were compromised.',
  'port scan': 'Review which network services are exposed, turn off ones you do not need, and restrict administrative services to trusted networks.',
  'unauthorized device access': 'Identify the device and confirm whether it is authorized. If it is not, disconnect or isolate it and revoke its network access.',
  'directory traversal': 'Restrict file requests to the intended folder and update the affected application. Do not rely only on blocking the requesting IP.',
  ddos: 'Use rate limiting and your hosting or network provider’s traffic-protection features. A local firewall rule alone may not stop a large distributed attack.',
}

const getMitigationExplanation = (incident) => {
  const sourceIp = String(incident.source_ip || '')
  const action = String(incident.action_required || '').trim()
  const rule = String(incident.firewall_rule || '').toLowerCase()
  const attackType = normalizeIntrusionType(incident.anomaly_type)
  const typeGuidance = mitigationGuidance[attackType]
  const blocksSourceWithIptables =
    rule.includes('iptables') && rule.includes('-j drop') && rule.includes('-s')

  if (/^127(?:\.\d{1,3}){3}$/.test(sourceIp) || sourceIp === '::1') {
    return `This alert came from this computer (${sourceIp}). A rule targeting it could block local traffic, not an outside attacker. Do not apply it for a localhost test.${typeGuidance ? ` For a real ${incident.anomaly_type} issue: ${typeGuidance}` : ''}`
  }

  if (typeGuidance) {
    const firewallNote = blocksSourceWithIptables
      ? ` The generated Linux firewall rule would also discard incoming traffic from ${sourceIp || 'the listed source IP'}; it does not fix the application weakness.`
      : ''
    return `${typeGuidance}${firewallNote}`
  }

  if (/rate.?limit|limit requests/i.test(action)) {
    return 'This recommendation would limit how many requests are accepted over time, which can reduce repeated attempts. It does not confirm the source is malicious or fix the underlying weakness.'
  }

  if (/patch|update|upgrade/i.test(action)) {
    return 'This recommendation is to update or patch the affected software, which may remove the weakness being targeted. Confirm the correct product and version before applying an update.'
  }

  if (/block|deny|firewall/i.test(action)) {
    if (blocksSourceWithIptables) {
      return `This Linux firewall rule would discard incoming traffic from ${sourceIp || 'the listed source IP'}. It may block all connections from that address to this machine; confirm it is not a trusted user or service.`
    }
    return `This recommendation is intended to block traffic associated with ${sourceIp || 'the listed source IP'}. Check that the address is correct, since firewall rules can also block legitimate users.`
  }

  return `The suggested action is: ${action || 'No action was provided.'} Review what it changes and confirm it is appropriate for your system before using it.`
}

// Interactive Live SVG Threat Map Component
const LiveThreatMap = ({ threats, onNodeClick }) => {
  const uniqueAttackers = Array.from(new Set(threats.filter(t => t.source_ip).map(t => t.source_ip))).slice(0, 6);
  const cx = 400; 
  const cy = 160; 
  const radius = 120; 

  return (
    <div className="bg-slate-900/50 p-6 rounded-lg mb-8 shadow-inner border border-slate-700 relative overflow-hidden h-[340px]">
      <div className="flex justify-between items-center absolute w-[calc(100%-3rem)] z-10">
        <h2 className="text-lg font-semibold text-cyan-400 flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-red-500 animate-ping"></span>
          Live Attack Topology
        </h2>
        {uniqueAttackers.length > 0 && (
          <span className="text-xs text-slate-400 italic">Click any node to filter ledger</span>
        )}
      </div>
      
      {uniqueAttackers.length === 0 ? (
        <div className="flex h-full items-center justify-center">
          <p className="text-emerald-500 font-mono animate-pulse">Monitoring... No active threats detected.</p>
        </div>
      ) : (
        <svg viewBox="0 0 800 320" className="w-full h-full pt-4">
          <defs>
            <style>
              {`
                @keyframes incoming-laser { to { stroke-dashoffset: -20; } }
                .laser-beam { animation: incoming-laser 0.5s linear infinite; }
              `}
            </style>
          </defs>

          {/* Draw Lasers */}
          {uniqueAttackers.map((ip, index) => {
            const angle = (index / uniqueAttackers.length) * (2 * Math.PI);
            const ax = cx + radius * Math.cos(angle);
            const ay = cy + radius * Math.sin(angle);
            return (
              <line key={`laser-${ip}`} x1={ax} y1={ay} x2={cx} y2={cy} stroke="#ef4444" strokeWidth="3" strokeDasharray="10, 10" className="laser-beam opacity-80" />
            );
          })}

          {/* Central NIDS Server */}
          <circle cx={cx} cy={cy} r="25" className="fill-slate-800 stroke-cyan-500 stroke-4" />
          <circle cx={cx} cy={cy} r="35" className="fill-transparent stroke-cyan-400 stroke-1 animate-ping opacity-40" />
          <text x={cx} y={cy} dy="5" className="fill-cyan-400 text-2xl font-bold" textAnchor="middle">🛡️</text>
          <text x={cx} y={cy + 45} className="fill-cyan-300 text-xs font-bold" textAnchor="middle">NIDS CORE</text>

          {/* Interactive Attacker Nodes */}
          {uniqueAttackers.map((ip, index) => {
            const angle = (index / uniqueAttackers.length) * (2 * Math.PI);
            const ax = cx + radius * Math.cos(angle);
            const ay = cy + radius * Math.sin(angle);
            return (
              <g 
                key={`node-${ip}`} 
                onClick={() => onNodeClick(ip)}
                className="cursor-pointer group hover:opacity-100 transition-all duration-200"
                style={{ transformOrigin: `${ax}px ${ay}px` }}
              >
                {/* Node Background with Hover Effect */}
                <circle cx={ax} cy={ay} r="16" className="fill-slate-900 stroke-red-500 stroke-2 group-hover:fill-red-950 transition-colors" />
                <circle cx={ax} cy={ay} r="24" className="fill-transparent stroke-red-500 stroke-1 opacity-50 animate-pulse group-hover:stroke-red-400" />
                <text x={ax} y={ay + 4} className="fill-red-400 text-sm" textAnchor="middle">💀</text>
                <text x={ax} y={ay - 26} className="fill-red-300 text-[12px] font-mono font-bold drop-shadow-md group-hover:text-white transition-colors" textAnchor="middle">{ip}</text>
              </g>
            );
          })}
        </svg>
      )}
    </div>
  );
};

const ThreatCard = ({ incident, onDelete }) => {
  const [isExpanded, setIsExpanded] = useState(false);

  return (
    <div className="bg-slate-800 rounded-lg p-6 border-l-4 border-red-500 shadow-md mb-6 transition-all">
      <div className="flex justify-between items-start mb-4">
        <div>
          <h3 className="text-lg font-bold text-red-400">{incident.anomaly_type} Detected</h3>
          <p className="text-sm text-slate-400">Target IP: <span className="text-slate-200 font-mono">{incident.source_ip}</span> | Time: {incident.timestamp}</p>
        </div>
        <span className={`px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider ${
          incident.severity_level?.toLowerCase() === 'critical' ? 'bg-red-900 text-red-200' :
          incident.severity_level?.toLowerCase() === 'high' ? 'bg-orange-900 text-orange-200' :
          'bg-yellow-900 text-yellow-200'
        }`}>
          {incident.severity_level || "UNKNOWN"}
        </span>
      </div>

      <div className="mb-4">
        <p className="text-slate-300 text-sm"><strong className="text-white">Threat Profile:</strong> {incident.vulnerability_description}</p>
      </div>

      <div className="flex gap-2 mb-4 border-b border-slate-700 pb-4">
        <button
          onClick={() => setIsExpanded(!isExpanded)}
          className="text-xs bg-slate-700 hover:bg-cyan-600 text-white px-3 py-1.5 rounded transition-colors"
        >
          {isExpanded ? "Hide Details" : "Know More"}
        </button>
        <button
          onClick={() => navigator.clipboard.writeText(incident.source_ip)}
          className="text-xs bg-slate-700 hover:bg-slate-600 text-white px-3 py-1.5 rounded transition-colors"
        >
          Copy IP
        </button>
        <button
          onClick={() => navigator.clipboard.writeText(incident.firewall_rule)}
          className="text-xs bg-slate-700 hover:bg-slate-600 text-white px-3 py-1.5 rounded transition-colors"
        >
          Copy Rule
        </button>
        <button
          onClick={() => onDelete(incident.id)}
          className="text-xs bg-red-900/40 hover:bg-red-600 text-red-300 hover:text-white border border-red-800/50 px-3 py-1.5 rounded transition-colors ml-auto"
        >
          Delete Error
        </button>
      </div>

      {isExpanded && (
        <div className="bg-slate-900/50 p-4 rounded-md mb-4 border border-slate-700">
          <h4 className="text-cyan-400 text-sm font-bold mb-2">Deep Dive Analysis</h4>
          <div className="grid gap-3">
            <div>
              <span className="text-xs text-slate-500 uppercase font-bold">Mitigation in Plain Language</span>
              <p className="text-sm text-slate-300 mt-1">{getMitigationExplanation(incident)}</p>
              <p className="text-xs text-amber-300 mt-2">
                This is a generated suggestion and has not been applied automatically. Review it before taking action.
              </p>
            </div>
            <div>
              <span className="text-xs text-slate-500 uppercase font-bold">CVE Identifier</span>
              {incident.cve_id && incident.cve_id.toLowerCase() !== "null" ? (
                <p className="text-sm text-slate-300">
                  {incident.cve_id} - <a href={`https://nvd.nist.gov/vuln/detail/${incident.cve_id}`} target="_blank" rel="noreferrer" className="text-cyan-500 hover:underline">View on NVD Directory ↗</a>
                </p>
              ) : (
                <p className="text-sm text-slate-400 italic">No specific CVE assigned (Generic Attack Pattern)</p>
              )}
            </div>
            <div>
              <span className="text-xs text-slate-500 uppercase font-bold">Raw Packet Evidence</span>
              <code className="block bg-black text-emerald-500 p-2 mt-1 rounded text-xs font-mono break-all">
                {incident.raw_evidence || "No raw data captured."}
              </code>
            </div>
            <div>
              <span className="text-xs text-slate-500 uppercase font-bold">AI Confidence Score</span>
              <p className="text-sm text-slate-300">{(incident.confidence_score * 100).toFixed(1)}% Match</p>
            </div>
          </div>
        </div>
      )}

      <div className="bg-slate-900 p-4 rounded-md">
        <p className="text-xs text-cyan-500 font-bold uppercase mb-2">Generated Mitigation Strategy ({incident.action_required})</p>
        <code className="text-emerald-400 text-sm font-mono block">
          {incident.firewall_rule}
        </code>
      </div>
    </div>
  )
}

function App() {
  const [incidents, setIncidents] = useState([])
  const [devices, setDevices] = useState([])
  const [file, setFile] = useState(null)
  const [isProcessing, setIsProcessing] = useState(false)
  const [latestSessionCount, setLatestSessionCount] = useState(0)
  
  // State for Filters
  const [searchQuery, setSearchQuery] = useState("")
  const [severityFilter, setSeverityFilter] = useState("All")
  const [intrusionTypeFilter, setIntrusionTypeFilter] = useState("All")

  useEffect(() => {
    fetchIncidents()
    fetchDevices()
    const interval = setInterval(() => {
      fetchIncidents()
      fetchDevices()
    }, 5000)
    return () => clearInterval(interval)
  }, [])

  const fetchIncidents = async () => {
    try {
      const response = await fetch('http://127.0.0.1:5000/incidents')
      const data = await response.json()
      if (Array.isArray(data)) setIncidents(data.reverse())
    } catch (error) {
      console.error("Error fetching incidents:", error)
    }
  }

  const fetchDevices = async () => {
    try {
      const response = await fetch('http://127.0.0.1:5000/devices')
      const data = await response.json()
      if (Array.isArray(data)) setDevices(data)
    } catch (error) {
      console.error("Error fetching devices:", error)
    }
  }

  const allowDevice = async (mac) => {
    try {
      const response = await fetch(`http://127.0.0.1:5000/devices/${encodeURIComponent(mac)}/allow`, { method: 'POST' })
      if (response.ok) {
        fetchDevices()
        fetchIncidents()
      }
    } catch (error) {
      console.error("Failed to allow device:", error)
    }
  }

  const revokeDevice = async (mac) => {
    try {
      const response = await fetch(`http://127.0.0.1:5000/devices/${encodeURIComponent(mac)}/revoke`, { method: 'POST' })
      if (response.ok) fetchDevices()
    } catch (error) {
      console.error("Failed to revoke device:", error)
    }
  }

  const trustAllDevices = async () => {
    try {
      const response = await fetch('http://127.0.0.1:5000/devices/trust-all', { method: 'POST' })
      if (response.ok) {
        fetchDevices()
        fetchIncidents()
      }
    } catch (error) {
      console.error("Failed to trust all devices:", error)
    }
  }

  const removeDevice = async (mac) => {
    try {
      const response = await fetch(`http://127.0.0.1:5000/devices/${encodeURIComponent(mac)}`, { method: 'DELETE' })
      if (response.ok) fetchDevices()
    } catch (error) {
      console.error("Failed to remove device:", error)
    }
  }

  const handleFileChange = (e) => { if (e.target.files) setFile(e.target.files[0]) }

  const handleUpload = async () => {
    if (!file) return alert("Please select a log file first.")
    setIsProcessing(true)
    const formData = new FormData()
    formData.append("file", file)

    try {
      const response = await fetch('http://127.0.0.1:5000/analyze-file', { method: 'POST', body: formData })
      const result = await response.json()
      if (result.status === "success") {
        setLatestSessionCount(result.processed_count)
        fetchIncidents() 
      } else alert(result.message || "Upload failed.")
    } catch (error) {
      alert("Error connecting to the backend.")
    } finally {
      setIsProcessing(false)
      setFile(null)
    }
  }

  const clearHistory = async () => {
    if (!window.confirm("Permanently delete ALL threat history?")) return;
    try {
      const response = await fetch("http://127.0.0.1:5000/incidents", { method: "DELETE" });
      if (response.ok) {
        setIncidents([]); 
        setLatestSessionCount(0);
      }
    } catch (error) { console.error("Failed to clear history:", error); }
  }

  const deleteSingleIncident = async (id) => {
    if (!window.confirm("Delete this specific threat?")) return;
    try {
      const endpoint = id ? `http://127.0.0.1:5000/incidents/${id}` : null;
      if (!endpoint) return alert("Database ID missing.");
      
      const response = await fetch(endpoint, { method: "DELETE" });
      if (response.ok) fetchIncidents();
    } catch (error) { console.error("Failed to delete incident:", error); }
  }
  const handleMapNodeClick = (ip) => {
    setSearchQuery(ip); // Auto-fill the search bar
    
    // Smooth scroll down to the filter bar / ledger
    setTimeout(() => {
      document.getElementById('threat-ledger-section').scrollIntoView({ 
        behavior: 'smooth', 
        block: 'start' 
      });
    }, 100);
  };

  // Filter Logic (Safely handles empty search box)
  const filteredIncidents = incidents.filter(incident => {
    const search = searchQuery.toLowerCase();
    
    const matchesSearch = !search || 
      incident.source_ip?.toLowerCase().includes(search) || 
      incident.anomaly_type?.toLowerCase().includes(search) ||
      incident.cve_id?.toLowerCase().includes(search) ||
      incident.vulnerability_description?.toLowerCase().includes(search) ||
      incident.raw_evidence?.toLowerCase().includes(search);
    
    const matchesSeverity = severityFilter === "All" || incident.severity_level?.toLowerCase() === severityFilter.toLowerCase();
    const matchesIntrusionType = intrusionTypeFilter === "All" ||
      normalizeIntrusionType(incident.anomaly_type) === intrusionTypeFilter;
    
    return matchesSearch && matchesSeverity && matchesIntrusionType;
  });

  const intrusionTypes = [
    ...commonIntrusionTypes,
    ...incidents.map(incident => incident.anomaly_type?.replace(/\s+detected$/i, '').trim()).filter(Boolean),
  ].reduce((types, type) => {
    if (!types.some(existing => normalizeIntrusionType(existing) === normalizeIntrusionType(type))) {
      types.push(type)
    }
    return types
  }, [])

  const latestThreats = filteredIncidents.slice(0, latestSessionCount)
  const historicalThreats = filteredIncidents.slice(latestSessionCount)

  const groupedHistoricalThreats = historicalThreats.reduce((groups, incident) => {
    const dateString = incident.timestamp ? incident.timestamp.split(':')[0] : 'Unknown Date';
    if (!groups[dateString]) groups[dateString] = [];
    groups[dateString].push(incident);
    return groups;
  }, {});

  return (
    <div className="min-h-screen bg-slate-900 text-slate-100 p-8 font-sans">
      <div className="max-w-6xl mx-auto">
        
        {/* Header */}
        <header className="mb-8 border-b border-slate-700 pb-4 flex justify-between items-end">
          <div>
            <h1 className="text-3xl font-bold text-cyan-400">AI-Driven NIDS Dashboard</h1>
            <p className="text-slate-400 mt-2">Autonomous Network Intrusion Detection & Mitigation</p>
          </div>
          
          <div className="flex gap-3">
            <button onClick={clearHistory} className="bg-red-900/40 hover:bg-red-700 text-red-200 hover:text-white border border-red-800 hover:border-red-600 px-4 py-2 rounded-md font-medium text-sm transition-colors flex items-center gap-2">
              Clear History
            </button>
            <button onClick={() => window.open('http://127.0.0.1:5000/export-report', '_blank')} className="bg-slate-700 hover:bg-cyan-600 text-white px-4 py-2 rounded-md font-medium text-sm transition-colors flex items-center gap-2">
              Export PDF
            </button>
          </div>
        </header>
        
        {/* --- NEW LIVE THREAT MAP --- */}
        <LiveThreatMap threats={filteredIncidents} onNodeClick={handleMapNodeClick} />

        {/* Network Access Control (Wi-Fi / Hotspot Devices) */}
        <div className="bg-slate-800 p-6 rounded-lg mb-8 shadow-lg border border-slate-700">
          <div className="flex flex-wrap justify-between items-center gap-4 mb-4">
            <div>
              <h2 className="text-xl font-semibold text-white flex items-center gap-2">
                Network Devices (Wi-Fi / Hotspot Access Control)
                {devices.some(d => d.status === 'untrusted') && (
                  <span className="px-2.5 py-0.5 text-xs font-bold bg-red-600 text-white rounded-full animate-pulse">
                    {devices.filter(d => d.status === 'untrusted').length} New Device Alert
                  </span>
                )}
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                New devices joining your network trigger an AI intrusion alert until you accept and allow them.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-xs text-slate-300 bg-slate-900 px-3 py-1.5 rounded border border-slate-700">
                Trusted: <strong className="text-emerald-400">{devices.filter(d => d.status === 'trusted').length}</strong> | Total: <strong>{devices.length}</strong>
              </span>
              {devices.some(d => d.status === 'untrusted') && (
                <button
                  onClick={trustAllDevices}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white px-4 py-1.5 rounded text-xs font-semibold transition-colors"
                >
                  Accept All Current
                </button>
              )}
            </div>
          </div>

          {devices.length === 0 ? (
            <p className="text-sm text-slate-400 italic">
              No devices reported yet. Run <code className="text-cyan-400">network_monitor.py</code> as Administrator to monitor your Wi-Fi / Hotspot.
            </p>
          ) : (
            <div className="grid gap-3">
              {devices.map((dev) => {
                const isUntrusted = dev.status === 'untrusted';
                return (
                  <div
                    key={dev.mac_address}
                    className={`flex flex-wrap items-center justify-between gap-4 p-4 rounded-md border ${
                      isUntrusted
                        ? 'bg-red-950/30 border-red-600/70'
                        : 'bg-slate-900/70 border-slate-700'
                    }`}
                  >
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase ${
                            isUntrusted
                              ? 'bg-red-600 text-white'
                              : 'bg-emerald-900 text-emerald-300 border border-emerald-700'
                          }`}
                        >
                          {isUntrusted ? 'New / Intrusion' : 'Trusted'}
                        </span>
                        <span className="font-mono text-sm text-white font-semibold">{dev.ip_address}</span>
                        <span className="font-mono text-xs text-slate-400">({dev.mac_address})</span>
                      </div>
                      <p className="text-xs text-slate-400">
                        Host: <span className="text-slate-300">{dev.hostname || 'Unknown Device'}</span> | Last seen: {dev.last_seen}
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      {isUntrusted ? (
                        <button
                          onClick={() => allowDevice(dev.mac_address)}
                          className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded text-xs font-semibold transition-colors"
                        >
                          Accept & Allow
                        </button>
                      ) : (
                        <button
                          onClick={() => revokeDevice(dev.mac_address)}
                          className="bg-slate-700 hover:bg-amber-600 text-slate-200 hover:text-white px-3 py-1.5 rounded text-xs font-medium transition-colors"
                        >
                          Revoke
                        </button>
                      )}
                      <button
                        onClick={() => removeDevice(dev.mac_address)}
                        className="bg-red-900/40 hover:bg-red-600 text-red-300 hover:text-white border border-red-800/50 px-3 py-1.5 rounded text-xs transition-colors"
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Upload Section */}
        <div className="bg-slate-800 p-6 rounded-lg mb-8 shadow-lg border border-slate-700">
          <h2 className="text-xl font-semibold mb-4 text-white">Log Ingestion Engine</h2>
          <div className="flex items-center gap-4">
            <input type="file" onChange={handleFileChange} className="block w-full text-sm text-slate-400 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-cyan-500 file:text-white hover:file:bg-cyan-600 transition-colors"/>
            <button onClick={handleUpload} disabled={isProcessing} className="bg-emerald-600 hover:bg-emerald-500 text-white px-6 py-2 rounded-md font-medium transition-colors disabled:opacity-50 min-w-[180px]">
              {isProcessing ? "Analyzing..." : "Run AI Analysis"}
            </button>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="bg-slate-800 p-4 rounded-lg mb-8 shadow-md border border-slate-700 flex flex-wrap gap-4 items-center">
          <div className="flex-1">
            <input 
              type="text" 
              placeholder="Search by IP, Threat Type, or CVE..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-900 text-white border border-slate-600 rounded px-4 py-2 text-sm focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="flex flex-wrap gap-4">
            <select
              aria-label="Filter by intrusion type"
              value={intrusionTypeFilter}
              onChange={(e) => setIntrusionTypeFilter(e.target.value)}
              className="bg-slate-900 text-white border border-slate-600 rounded px-4 py-2 text-sm focus:outline-none focus:border-cyan-500"
            >
              <option value="All">All Intrusion Types</option>
              {intrusionTypes.map(type => (
                <option key={normalizeIntrusionType(type)} value={normalizeIntrusionType(type)}>
                  {type} Detected
                </option>
              ))}
            </select>
            <select 
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-slate-900 text-white border border-slate-600 rounded px-4 py-2 text-sm focus:outline-none focus:border-cyan-500"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
        </div>

        {/* Current Scan Results */}
        {latestSessionCount > 0 && latestThreats.length > 0 && (
          <div className="mb-12">
            <h2 className="text-2xl font-semibold mb-4 border-b border-red-500 pb-2 text-red-400">
              🚨 Current Scan Results
            </h2>
            <div className="grid gap-2">
              {latestThreats.map((incident, index) => (
                <ThreatCard
                  key={incident.id ?? `latest-${incident.timestamp}-${incident.source_ip}-${index}`}
                  incident={incident}
                  onDelete={deleteSingleIncident}
                />
              ))}
            </div>
          </div>
        )}

        {/* Historical Ledger - Grouped by Date */}
        <div id="threat-ledger-section" className="pt-4">
          <h2 className="text-2xl font-semibold mb-6 border-b border-slate-700 pb-2 text-slate-300">
            Historical Threat Ledger
          </h2>
          
          {Object.keys(groupedHistoricalThreats).length === 0 ? (
            <p className="text-slate-500 italic">No threats match your current filters.</p>
          ) : (
            <div className="opacity-95">
              {Object.keys(groupedHistoricalThreats).map(date => (
                <div key={date} className="mb-8">
                  <h3 className="text-lg font-bold text-slate-400 border-b border-slate-700/50 pb-2 mb-4">
                    Threats Detected: {date}
                  </h3>
                  <div className="grid gap-2">
                    {groupedHistoricalThreats[date].map((incident, index) => (
                      <ThreatCard
                        key={incident.id ?? `history-${date}-${incident.timestamp}-${incident.source_ip}-${index}`}
                        incident={incident}
                        onDelete={deleteSingleIncident}
                      />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

      </div>
    </div>
  )
}

export default App