import { useState, useEffect } from 'react'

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

function App() {
  const [incidents, setIncidents] = useState([])
  const [file, setFile] = useState(null)
  const [isProcessing, setIsProcessing] = useState(false)
  const [latestSessionCount, setLatestSessionCount] = useState(0)
  
  // State for Filters
  const [searchQuery, setSearchQuery] = useState("")
  const [severityFilter, setSeverityFilter] = useState("All")

  useEffect(() => {
    fetchIncidents()
    const interval = setInterval(() => { fetchIncidents() }, 5000)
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
    
    return matchesSearch && matchesSeverity;
  });

  const latestThreats = filteredIncidents.slice(0, latestSessionCount)
  const historicalThreats = filteredIncidents.slice(latestSessionCount)

  const groupedHistoricalThreats = historicalThreats.reduce((groups, incident) => {
    const dateString = incident.timestamp ? incident.timestamp.split(':')[0] : 'Unknown Date';
    if (!groups[dateString]) groups[dateString] = [];
    groups[dateString].push(incident);
    return groups;
  }, {});

  // Threat Card Component
  const ThreatCard = ({ incident }) => {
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

        {/* Action Bar */}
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
            onClick={() => deleteSingleIncident(incident.id)}
            className="text-xs bg-red-900/40 hover:bg-red-600 text-red-300 hover:text-white border border-red-800/50 px-3 py-1.5 rounded transition-colors ml-auto"
          >
            Delete Error
          </button>
        </div>

        {/* Expanded "Know More" Section */}
        {isExpanded && (
          <div className="bg-slate-900/50 p-4 rounded-md mb-4 border border-slate-700">
            <h4 className="text-cyan-400 text-sm font-bold mb-2">Deep Dive Analysis</h4>
            <div className="grid gap-3">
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

        {/* Upload Section */}
        <div className="bg-slate-800 p-6 rounded-lg mb-8 shadow-lg border border-slate-700"></div>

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
        <div className="bg-slate-800 p-4 rounded-lg mb-8 shadow-md border border-slate-700 flex gap-4 items-center">
          <div className="flex-1">
            <input 
              type="text" 
              placeholder="Search by IP, Threat Type, or CVE..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-900 text-white border border-slate-600 rounded px-4 py-2 text-sm focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div>
            <select 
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
              {latestThreats.map((incident, index) => <ThreatCard key={`latest-${index}`} incident={incident} />)}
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
                      <ThreatCard key={`history-${date}-${index}`} incident={incident} />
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