# Evidence-Driven Log IDS — Live Demonstration Runbook

> **Scope note:** This system is an **evidence-driven log intrusion detection console** (Apache Combined, Nginx, and JSONL logs). It does not perform packet-level network capture or automatic host blocking/mitigation. HTTP `200`/`302` status codes increase risk context weight (`+5` on signature rules) but do not prove exploit success.

---

## 1. Prerequisites & Environment Assumptions
- **OS & Shell:** Windows PowerShell 5.1+
- **Python venv:** `.\venv\Scripts\python.exe` (project virtual environment with Flask backend dependencies installed)
- **Node / npm:** Node.js + `frontend\node_modules` already installed
- **Isolated Demo Database:** Use a temporary SQLite path (never `backend\ids_ledger.db`) so production/existing data stays untouched.
- **Demo Dataset:** `demo\synthetic_ids_demo.log` (45 lines across 7 scenarios using RFC 5737 documentation IPs).

---

## 2. Terminal 1 — Start Isolated Flask Backend
Working directory: **repository root** (`AI_Intrusion_Detection`)

```powershell
$demoDir = Join-Path $env:TEMP ("ids-demo-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Path $demoDir | Out-Null
$env:DB_PATH = Join-Path $demoDir "demo_ids.db"
$env:ALLOWED_ORIGINS = "http://localhost:5173"
.\venv\Scripts\python.exe -m backend.app
```
Expected output: Flask listening on `http://127.0.0.1:5000`. Leave Terminal 1 open (note `$demoDir` for cleanup).

---

## 3. Terminal 2 — Start Frontend Dev Server
Working directory: **`frontend`** (`AI_Intrusion_Detection\frontend`)

```powershell
npm run dev
```
Expected output: Vite dev server listening on `http://localhost:5173` (proxying `/api` to `http://127.0.0.1:5000` via `vite.config.js`).

---

## 4. Browser URL
Open: `http://localhost:5173`

Verify the top command bar displays `API OK · DB OK · v1.0.0` and `0 incidents`, with the Incident Queue collapsed by default.

---

## 5. Synthetic Log Ingestion Steps
1. Click **Ingest Log** in the top command bar.
2. Click **Choose log file** (`input[type="file"]`) and select `demo\synthetic_ids_demo.log`.
3. Click **Ingest Log File**.
4. Confirm the status banner shows:
   - `Status: Ingested`
   - `Parsed: 45/45`
   - `Skipped: 0`
   - `Incidents: 6`
5. Confirm the bottom dock displays the `Latest ingest: 6 new` pill with a **Clear** button, and all 6 new incidents show cyan ground rings in the 3D scene.

---

## 6. Expected Incidents & Actual Rule IDs
| Scenario | Source IP | Target Service | Rule ID | Severity (Score) |
|---|---|---|---|---|
| SQL Injection | `203.0.113.10` | `web-portal` | `RULE-001` | `Critical` (`91`) |
| Directory Scan | `192.0.2.60` | `edge-gateway` | `RULE-005` | `High` (`72`) |
| XSS Probe | `203.0.113.20` | `web-portal` | `RULE-002` | `Medium` (`50`) |
| Path Traversal | `203.0.113.30` | `edge-gateway` | `RULE-003` | `Medium` (`50`) |
| Auth Failure Burst | `198.51.100.40` | `auth-service` | `RULE-004A` | `Medium` (`46`) |
| Unconfirmed Auth Burst | `198.51.100.50` | `auth-service` | `RULE-004B` | `Medium` (`36`) |
| Benign Normal Traffic | `192.0.2.10` | `web-portal` / `auth-service` / `edge-gateway` | None | No incident created |

---

## 7. Incident Queue & 3D Workspace Walkthrough
1. Click **Queue** in the top command bar to open the left-side `Incident Queue (6)` drawer.
2. Point out the `New` badge on each of the 6 newly ingested incidents and the `Critical` / `High` / `Medium` severity indicators.
3. Click **Sqli from 203.0.113.10 on web-portal** in the queue: the 3D camera focuses on its amber `Critical` pylon in the `web-portal` district and opens the right-side Forensic Inspector.
4. Click **Reset View** in the top bar (or click another 3D pylon directly) to demonstrate bidirectional Queue ↔ 3D synchronization.
5. Click **Clear** on the `Latest ingest: 6 new` pill to dismiss the recent-ingestion `New` badges and 3D ground rings.

---

## 8. Risk-Score Explanation (`B + F + C + D <= 100`)
In the Forensic Inspector for **Sqli from 203.0.113.10 on web-portal** (`91/100`):
- **Rule Base Weight (`B = 40`):** `RULE-001` base weight (`40`).
- **Event Frequency (`F = 16`):** `min(25, int(6 * log2(6 + 1))) = 16` across 6 correlated events.
- **Path Breadth (`D = 30`):** `min(30, 6 * (6 - 1)) = 30` across 6 distinct targeted paths.
- **Response Context (`C = 5`):** `+5` because a signature rule (`RULE-001`) had HTTP `200` responses in the correlated events.

---

## 9. Evidence Inspection & Clipboard Demonstration
Inside the Forensic Inspector:
1. Review **Matched Rule Hits** (`RULE-001`, `decoded_query`, matched spans such as `UNION SELECT`, `' OR 1=1`, `information_schema`).
2. Review **Original Raw Log Evidence** (preserved verbatim CLF lines).
3. Click **Copy IP**, **Copy** on a rule hit, and **Copy** on a raw log line; confirm each button displays `Copied`.

---

## 10. Source-IP Filtering
1. Click **Filter by IP** inside the Forensic Inspector (`203.0.113.10`).
2. Confirm the search input populates with `203.0.113.10`, the **Reset** button appears in the bottom dock, and the queue narrows to `1` incident.
3. Click **Clear IP filter** in the inspector (or **Reset** in the bottom dock) to restore all `6` incidents.

---

## 11. Deduplication Demonstration
1. Click **Ingest Log**, select the same `demo\synthetic_ids_demo.log` file again, and click **Ingest Log File**.
2. Confirm the status banner displays `Status: Deduplicated (already ingested)` and total incidents remain `6` (no duplicate incidents created, and no false `Latest ingest` highlight).

---

## 12. Cleanup of Temporary Resources
1. Press `Ctrl+C` in Terminal 2 (`npm run dev`) and Terminal 1 (`python -m backend.app`).
2. Remove the temporary demo database directory from Terminal 1:
```powershell
Remove-Item -Recurse -Force $demoDir
Remove-Item Env:DB_PATH, Env:ALLOWED_ORIGINS -ErrorAction SilentlyContinue
```
