import argparse
import ipaddress
import socket
import threading
import time
import requests
from scapy.all import ARP, Ether, conf, get_if_addr, get_if_list, sniff, srp

BACKEND_REPORT_URL = "http://127.0.0.1:5000/devices/report"
SCAN_INTERVAL_SECONDS = 10


def resolve_hostname(ip: str) -> str:
    """Best-effort reverse DNS lookup for a local IP address."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def detect_network():
    """
    Auto-detects the active Windows Mobile Hotspot (192.168.137.x) or Wi-Fi/LAN interface.
    Returns (iface, subnet_cidr, local_ip).
    """
    candidates = []
    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)
        except Exception:
            continue
        if not ip or ip in ("0.0.0.0", "127.0.0.1") or ip.startswith("169.254."):
            continue
        candidates.append((iface, ip))

    # Prefer Windows Mobile Hotspot subnet (192.168.137.x) if active
    for iface, ip in candidates:
        if ip.startswith("192.168.137."):
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            return iface, str(net), ip

    # Otherwise fall back to Scapy's default routed interface
    default_ip = get_if_addr(conf.iface)
    if default_ip and default_ip not in ("0.0.0.0", "127.0.0.1"):
        net = ipaddress.IPv4Network(f"{default_ip}/24", strict=False)
        return conf.iface, str(net), default_ip

    if candidates:
        iface, ip = candidates[0]
        net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        return iface, str(net), ip

    raise RuntimeError("No active Wi-Fi or Hotspot network interface found.")


def report_to_backend(ip: str, mac: str):
    """Reports a discovered device to the Flask NAC backend."""
    mac = mac.upper()
    if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return

    hostname = resolve_hostname(ip)
    try:
        resp = requests.post(
            BACKEND_REPORT_URL,
            json={"ip_address": ip, "mac_address": mac, "hostname": hostname},
            timeout=15,
        )
        data = resp.json()
        status = data.get("status")
        if status == "intrusion":
            print(f"[ALERT] New/Rogue Device Detected -> IP: {ip} | MAC: {mac} | Host: {hostname or 'Unknown'} | Reason: {data.get('reason')}")
        elif status == "untrusted" and not data.get("already_alerted"):
            print(f"[PENDING] Untrusted Device -> IP: {ip} | MAC: {mac} (Accept in Dashboard to allow)")
    except Exception as exc:
        print(f"[ERROR] Failed to report {ip} ({mac}) to backend: {exc}")


def arp_scan(iface, subnet_cidr: str):
    """Actively scans the local subnet via ARP broadcast."""
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet_cidr)
    answered, _ = srp(packet, iface=iface, timeout=2, verbose=False)
    for _, received in answered:
        report_to_backend(received.psrc, received.hwsrc)


def handle_arp_packet(packet):
    """Passive ARP listener callback to catch new devices immediately on join."""
    if packet.haslayer(ARP):
        arp = packet[ARP]
        if arp.psrc and arp.psrc != "0.0.0.0" and arp.hwsrc:
            report_to_backend(arp.psrc, arp.hwsrc)


def start_passive_listener(iface):
    """Runs passive ARP sniffing in a daemon thread."""
    sniff(
        filter="arp",
        iface=iface,
        prn=handle_arp_packet,
        store=False,
    )


def main():
    parser = argparse.ArgumentParser(description="AI-NIDS Windows Wi-Fi / Hotspot Device Monitor")
    parser.add_argument("--subnet", help="Target subnet in CIDR format (e.g. 192.168.137.0/24)")
    parser.add_argument("--iface", help="Network interface name to monitor")
    args = parser.parse_args()

    detected_iface, detected_subnet, local_ip = detect_network()
    iface = args.iface or detected_iface
    subnet = args.subnet or detected_subnet

    print("=" * 60)
    print("AI-NIDS Network Access Control (Wi-Fi / Hotspot Monitor)")
    print(f"Interface : {iface}")
    print(f"Local IP  : {local_ip}")
    print(f"Subnet    : {subnet}")
    print("Listening for new devices... Press Ctrl+C to stop.")
    print("=" * 60)

    # Report host machine itself first
    try:
        host_mac = Ether().src
        if host_mac and local_ip:
            report_to_backend(local_ip, host_mac)
    except Exception:
        pass

    listener_thread = threading.Thread(target=start_passive_listener, args=(iface,), daemon=True)
    listener_thread.start()

    try:
        while True:
            arp_scan(iface, subnet)
            time.sleep(SCAN_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        print("\nNetwork monitor stopped.")


if __name__ == "__main__":
    main()
