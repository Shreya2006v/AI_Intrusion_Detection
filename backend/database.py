import sqlite3
import json
from typing import List, Dict, Any

DB_NAME = "blackbox_ledger.db"

def init_db():
    """Initializes the SQLite Black Box Ledger schema."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            anomaly_type TEXT NOT NULL,
            confidence_score REAL NOT NULL,
            cve_id TEXT,
            severity_level TEXT NOT NULL,
            vulnerability_description TEXT NOT NULL,
            action_required TEXT NOT NULL,
            firewall_rule TEXT NOT NULL,
            raw_evidence TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS network_devices (
            mac_address TEXT PRIMARY KEY,
            ip_address TEXT NOT NULL,
            hostname TEXT,
            status TEXT NOT NULL DEFAULT 'untrusted',
            alerted INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def save_incident(incident_data: Dict[str, Any]):
    """Persists an analyzed threat payload into the database."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO security_incidents (
            timestamp, source_ip, anomaly_type, confidence_score,
            cve_id, severity_level, vulnerability_description,
            action_required, firewall_rule, raw_evidence
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        incident_data["timestamp"],
        incident_data["source_ip"],
        incident_data["anomaly_type"],
        incident_data["confidence_score"],
        incident_data["cve_id"],
        incident_data["severity_level"],
        incident_data["vulnerability_description"],
        incident_data["action_required"],
        incident_data["firewall_rule"],
        incident_data["raw_evidence"]
    ))
    conn.commit()
    conn.close()

def get_all_incidents() -> List[Dict[str, Any]]:
    """Retrieves all historical threat logs for the dashboard."""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM security_incidents ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def clear_all_incidents():
    """Deletes all historical threat records from the database."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM security_incidents")
    conn.commit()
    conn.close()

def delete_single_incident(incident_id: int):
    """Deletes a single specific threat from the database by its ID."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM security_incidents WHERE id = ?", (incident_id,))
    conn.commit()
    conn.close()

def delete_device_intrusion_alerts(ip_address: str, mac_address: str):
    """Removes rogue-device intrusion alerts for an accepted device."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM security_incidents WHERE (source_ip = ? OR raw_evidence LIKE ?) AND raw_evidence LIKE '%MAC:%'",
        (ip_address, f"%{mac_address}%")
    )
    conn.commit()
    conn.close()

def get_all_devices() -> List[Dict[str, Any]]:
    """Retrieves all discovered network devices."""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM network_devices
        ORDER BY CASE WHEN status = 'untrusted' THEN 0 ELSE 1 END, last_seen DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_device_by_mac(mac_address: str):
    """Fetches a single network device by MAC address."""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM network_devices WHERE mac_address = ?", (mac_address,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_trusted_device_by_ip(ip_address: str):
    """Fetches a trusted device currently associated with an IP address."""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM network_devices WHERE ip_address = ? AND status = 'trusted'",
        (ip_address,)
    )
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def upsert_device(mac_address: str, ip_address: str, hostname: str, status: str, alerted: int, timestamp: str):
    """Inserts a new device or updates an existing device's IP, hostname, and last_seen."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO network_devices (mac_address, ip_address, hostname, status, alerted, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mac_address) DO UPDATE SET
            ip_address = excluded.ip_address,
            hostname = COALESCE(NULLIF(excluded.hostname, ''), network_devices.hostname),
            last_seen = excluded.last_seen,
            alerted = MAX(network_devices.alerted, excluded.alerted)
    """, (mac_address, ip_address, hostname, status, alerted, timestamp, timestamp))
    conn.commit()
    conn.close()

def update_device_status(mac_address: str, status: str):
    """Updates a device's trust status ('trusted' or 'untrusted')."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    alerted = 0 if status == "trusted" else 1
    cursor.execute(
        "UPDATE network_devices SET status = ?, alerted = ? WHERE mac_address = ?",
        (status, alerted, mac_address)
    )
    conn.commit()
    conn.close()

def trust_all_devices():
    """Marks all currently discovered devices as trusted."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("UPDATE network_devices SET status = 'trusted', alerted = 0")
    conn.commit()
    conn.close()

def delete_device(mac_address: str):
    """Removes a device from the network_devices table."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM network_devices WHERE mac_address = ?", (mac_address,))
    conn.commit()
    conn.close()