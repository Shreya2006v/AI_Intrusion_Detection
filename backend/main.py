import re
import os
import shutil
from datetime import datetime
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS

from database import init_db, save_incident, get_all_incidents, clear_all_incidents, delete_single_incident
from log_parser import parse_and_filter_logs
from ai_engine import analyze_anomaly, map_vulnerability, generate_mitigation

app = Flask(__name__)

# Enable CORS for the React/Vite dashboard
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True)

# Initialize database on startup
with app.app_context():
    init_db()

@app.route("/", methods=["GET"])
def health_check():
    return jsonify({"status": "active", "service": "NIDS AI Pipeline"})

@app.route("/incidents", methods=["GET"])
def list_incidents():
    """Returns historical security incidents recorded in SQLite."""
    return jsonify(get_all_incidents())

@app.route("/incidents", methods=["DELETE"])
def clear_incidents():
    """Wipes the database and resets the ledger."""
    clear_all_incidents()
    return jsonify({"status": "success", "message": "All historical threats have been cleared."})

@app.route("/incidents/<int:incident_id>", methods=["DELETE"])
def delete_incident(incident_id):
    """Deletes a specific individual threat from the ledger."""
    delete_single_incident(incident_id)
    return jsonify({"status": "success", "message": f"Incident {incident_id} deleted."})

@app.route("/analyze-file", methods=["POST"])
def analyze_log_file():
    """
    Ingests a raw server log file, applies regex pre-filtering,
    executes the 3-agent AI pipeline, and saves results to the ledger.
    """
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    temp_file_path = f"temp_{file.filename}"
    try:
        # Save incoming file to disk temporarily
        file.save(temp_file_path)

        # Stage 1: Regex Pre-filtering
        flagged_logs = parse_and_filter_logs(temp_file_path)
        if not flagged_logs:
            return jsonify({"message": "No suspicious activity detected in uploaded log file.", "processed": 0, "incidents": []})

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

        return jsonify({
            "status": "success",
            "processed_count": len(processed_incidents),
            "incidents": processed_incidents
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        # Clean up temporary uploaded file
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)

@app.route("/export-report", methods=["GET"])
def export_threat_report():
    """Generates a PDF of all stored threats and returns it as a download."""
    from report_generator import create_pdf

    incidents = get_all_incidents()
    file_path = "NIDS_Executive_Report.pdf"

    # Generate the PDF file
    create_pdf(incidents, filename=file_path)

    # Return the file to the browser
    return send_file(
        file_path,
        as_attachment=True,
        download_name=file_path,
        mimetype="application/pdf"
    )

@app.route("/analyze-live", methods=["POST"])
def analyze_live_traffic():
    """Receives a live log line, checks for threats, and processes via AI."""
    data = request.get_json()
    if not data or "raw_log_line" not in data:
        return jsonify({"error": "Missing 'raw_log_line' in request body"}), 400

    raw_log_line = data["raw_log_line"]

    # 1. Quick inline regex to see if the live packet looks suspicious
    suspicious_patterns = re.compile(r'(UNION|SELECT|INSERT|DELETE|DROP|<script>|%3C|%3E|\.\./|/etc/passwd|jndi:ldap)', re.IGNORECASE)

    if not suspicious_patterns.search(raw_log_line):
        return jsonify({"status": "safe", "message": "Normal traffic ignored"})

    # 2. Extract the IP and format as a dictionary so the AI Engine can read it
    source_ip = raw_log_line.split(" ")[0]
    log_dict = {
        "ip": source_ip,
        "raw_data": raw_log_line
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
        return jsonify({"status": "success", "processed_count": 1})

    return jsonify({"status": "safe", "processed_count": 0})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
