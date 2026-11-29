from scapy.all import sniff
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.config import conf
import requests
from datetime import datetime

BACKEND_URL = "http://127.0.0.1:5000/analyze-live"

def process_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP) and packet.haslayer(Raw):
        payload = packet[Raw].load.decode(errors='ignore')
        
        # Drop internal requests to avoid recursive loops
        if "python-requests" in payload or "/analyze-live" in payload or "/incidents" in payload:
            return
            
        if payload.startswith("GET") or payload.startswith("POST"):
            source_ip = packet[IP].src
            timestamp = datetime.now().strftime('%d/%b/%Y:%H:%M:%S +0530')
            http_request_line = payload.split('\r\n')[0]
            
            # Cleanly formatted simulated log
            simulated_log = f'{source_ip} [{timestamp}] "{http_request_line}" 200 1024 "-" "Live-Scapy-Sniffer"'
            
            print(f"📡 Intercepted: {http_request_line} from {source_ip}")
            
            try:
                # Capture the response and print the JSON payload
                response = requests.post(BACKEND_URL, json={"raw_log_line": simulated_log})
                print(f"🧠 Backend Reply: {response.json()}")
            except Exception as e:
                print(f"❌ Failed to reach backend: {e}")

print("🛡️ Starting AI-NIDS Live Network Sniffer...")
print("Listening for HTTP traffic on port 5000 (Loopback). Press Ctrl+C to stop.")

# Sniff TCP traffic specifically on standard HTTP ports on the Loopback interface
sniff(filter="tcp port 5000", iface=conf.loopback_name, prn=process_packet, store=False)