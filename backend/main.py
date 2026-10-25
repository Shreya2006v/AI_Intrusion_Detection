import re
from fastapi.responses import FileResponse
from report_generator import create_pdf
import os
import shutil
from datetime import datetime
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from database import init_db, save_incident, get_all_incidents, clear_all_incidents, delete_single_incident
from log_parser import parse_and_filter_logs
from ai_engine import analyze_anomaly, map_vulnerability, generate_mitigation

app = FastAPI(
    title="AI-Driven Network Intrusion Detection Pipeline",
    version="1.0.0"
)

# Enable CORS for the future React/Vite dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize database on startup
@app.on_event("startup")
def startup_event():
    init_db()

@app.get("/")
def health_check():
    return {"status": "active", "service": "NIDS AI Pipeline"}

@app.get("/incidents")
def list_incidents():
    """Returns historical security incidents recorded in SQLite."""
    return get_all_incidents()

@app.delete("/incidents")
def clear_incidents():
    """Wipes the database and resets the ledger."""
    clear_all_incidents()
    return {"status": "success", "message": "All historical threats have been cleared."}

@app.delete("/incidents/{incident_id}")
def delete_incident(incident_id: int):
    """Deletes a specific individual threat from the ledger."""
    delete_single_incident(incident_id)
    return {"status": "success", "message": f"Incident {incident_id} deleted."}

@app.post("/analyze-file")
async def analyze_log_file(file: UploadFile = File(...)):
    """
    Ingests a raw server log file, applies regex pre-filtering,
    executes the 3-agent AI pipeline, and saves results to the ledger.
    """
    temp_file_path = f"temp_{file.filename}"
    try:
        # Save incoming file to disk temporarily
        with open(temp_file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        # Stage 1: Regex Pre-filtering
        flagged_logs = parse_and_filter_logs(temp_file_path)
        if not flagged_logs:
            return {"message": "No suspicious activity detected in uploaded log file.", "processed": 0, "incidents": []}

        processed_incidents = []

        # Stage 2: Autonomous Multi-Agent Pipeline
        for log_entry in flagged_logs:
            # Agent 1: Anomaly Detector (IDS)
            anomaly = analyze_anomaly(log_entry)

            # Agent 2: Vulnerability Mapper (SIEM)
            vuln = map_vulnerability(anomaly)

            # Agent 3: Mitigation Strategist (IPS)
            mitigation = generate_mitigation(vuln)

            # Prepare structured record
            incident_payload = {
                "timestamp": log_entry.get("timestamp") or datetime.utcnow().strftime('%d/%b/%Y:%H:%M:%S +0530'),
                "source_ip": anomaly.source_ip,
                "anomaly_type": anomaly.anomaly_type,
                "confidence_score": anomaly.confidence_score,
                "cve_id": vuln.cve_id,
                "severity_level": vuln.severity_level,
                "vulnerability_description": vuln.vulnerability_description,
                "action_required": mitigation.action_required,
                "firewall_rule": mitigation.firewall_rule_syntax,
                "raw_evidence": anomaly.raw_evidence
            }

            # Stage 3: Persistence in Black Box Ledger
            save_incident(incident_payload)
            processed_incidents.append(incident_payload)

        return {
            "status": "success",
            "processed_count": len(processed_incidents),
            "incidents": processed_incidents
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        # Clean up temporary uploaded file
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)

@app.get("/export-report")
def export_threat_report():
    """Generates a PDF of all stored threats and returns it as a download."""
    incidents = get_all_incidents()
    file_path = "NIDS_Executive_Report.pdf"
    
    # Generate the PDF file
    create_pdf(incidents, filename=file_path)
    
    # Return the file to the browser
    return FileResponse(
        path=file_path, 
        filename=file_path, 
        media_type='application/pdf'
    )

class LiveLogData(BaseModel):
    raw_log_line: str

@app.post("/analyze-live")
async def analyze_live_traffic(data: LiveLogData):
    """Receives a live log line, checks for threats, and processes via AI."""
    
    # 1. Quick inline regex to see if the live packet looks suspicious
    suspicious_patterns = re.compile(r'(UNION|SELECT|INSERT|DELETE|DROP|<script>|%3C|%3E|\.\./|/etc/passwd|jndi:ldap)', re.IGNORECASE)
    
    if not suspicious_patterns.search(data.raw_log_line):
        return {"status": "safe", "message": "Normal traffic ignored"}

    # 2. Extract the IP and format as a dictionary so the AI Engine can read it
    source_ip = data.raw_log_line.split(" ")[0]
    log_dict = {
        "ip": source_ip,
        "raw_data": data.raw_log_line
    }

    # 3. Process the threat through the Groq AI Engine using the dictionary
    anomaly_report = analyze_anomaly(log_dict)
    
    # 4. Filter by confidence score since AnomalyReport model lacks boolean flags
    if anomaly_report.confidence_score > 0.5:     
        vuln_mapping = map_vulnerability(anomaly_report)
        mitigation = generate_mitigation(vuln_mapping)
        
        # 5. Store in SQLite Black Box Ledger
        save_incident({
            "timestamp": datetime.utcnow().strftime('%d/%b/%Y:%H:%M:%S +0530'),
            "source_ip": anomaly_report.source_ip,
            "anomaly_type": anomaly_report.anomaly_type,
            "confidence_score": anomaly_report.confidence_score,
            "cve_id": vuln_mapping.cve_id,
            "severity_level": vuln_mapping.severity_level, 
            "vulnerability_description": vuln_mapping.vulnerability_description,
            "action_required": mitigation.action_required,
            "firewall_rule": mitigation.firewall_rule_syntax,
            "raw_evidence": anomaly_report.raw_evidence 
        })
        return {"status": "success", "processed_count": 1}

    return {"status": "safe", "processed_count": 0}