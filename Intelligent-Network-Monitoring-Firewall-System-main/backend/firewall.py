from scapy.all import AsyncSniffer
from scapy.layers.dns import DNS, DNSQR
from collections import defaultdict, deque
import time
import subprocess
import socket
from database import log_event, block_ip_db, unblock_ip_db
from ml_detection import ml_detect
from geoip import get_geoip
from app_detection import detect_application
from threat_intel import get_reputation_score
from alerts import send_telegram

blocked_ips = set()
port_scan_tracker = defaultdict(lambda: deque(maxlen=100))
ddos_tracker = defaultdict(lambda: deque(maxlen=1000))
brute_tracker = defaultdict(lambda: deque(maxlen=50))
beacon_tracker = defaultdict(list)

sniffer = None
log_callback = None

LOCAL_IP = None

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

LOCAL_IP = get_local_ip()

def block_ip(ip, reason=""):
    if ip in blocked_ips:
        return
    geo = get_geoip(ip)
    try:
        # Windows Firewall rule
        cmd = f'netsh advfirewall firewall add rule name="Block_{ip}" dir=in action=block remoteip={ip}'
        subprocess.run(cmd, shell=True, capture_output=True)
    except:
        pass
    blocked_ips.add(ip)
    block_ip_db(ip, geo)
    log_event("BLOCK", f"{ip} blocked. Reason: {reason}")
    if log_callback:
        log_callback({
            "direction": "ALERT",
            "src": ip,
            "dst": "N/A",
            "host": "BLOCKED",
            "port": "N/A",
            "size": 0,
            "alert": f"BLOCKED: {reason}"
        })
    # Send alert
    send_telegram(f"🚨 Firewall blocked {ip} due to {reason}")

def unblock_ip(ip):
    try:
        cmd = f'netsh advfirewall firewall delete rule name="Block_{ip}"'
        subprocess.run(cmd, shell=True, capture_output=True)
    except:
        pass
    blocked_ips.discard(ip)
    unblock_ip_db(ip)
    if log_callback:
        log_callback({
            "direction": "INFO",
            "src": ip,
            "dst": "N/A",
            "host": "UNBLOCKED",
            "port": "N/A",
            "size": 0,
            "alert": "IP UNBLOCKED"
        })

def monitor(packet):
    try:
        # DNS queries
        if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:
            dns_query = packet[DNSQR].qname.decode().rstrip(".")
            log_event("DNS", dns_query)
            if log_callback and packet.haslayer("IP"):
                log_callback({
                    "direction": "DNS",
                    "src": packet["IP"].src,
                    "dst": packet["IP"].dst,
                    "host": dns_query,
                    "app": "DNS",
                    "port": 53,
                    "size": len(packet),
                    "alert": "DNS QUERY"
                })
            return

        if packet.haslayer("IP"):
            src = packet["IP"].src
            dst = packet["IP"].dst
            size = len(packet)
            port = "N/A"
            if packet.haslayer("TCP"):
                port = packet["TCP"].dport
            elif packet.haslayer("UDP"):
                port = packet["UDP"].dport

            if src == LOCAL_IP:
                direction = "OUTGOING"
                ip_to_check = dst
            else:
                direction = "INCOMING"
                ip_to_check = src

            now = time.time()
            alert = "NORMAL"

            # Skip if already blocked
            if ip_to_check in blocked_ips:
                return

            # --- Threat detection ---
            # Port scan
            scan_tracker = port_scan_tracker[ip_to_check]
            scan_tracker.append(now)
            if len(scan_tracker) > 20 and (now - scan_tracker[0]) < 10:
                alert = "PORT SCAN"
                block_ip(ip_to_check, "Port scan detected")
                return

            # DDoS / flood
            ddos_tracker[ip_to_check].append(size)
            if len(ddos_tracker[ip_to_check]) > 500:
                time_span = now - ddos_tracker[ip_to_check][0]
                if time_span < 1:
                    alert = "DDoS"
                    block_ip(ip_to_check, "DDoS flood")
                    return

            # Brute force on sensitive ports
            if packet.haslayer("TCP") and packet["TCP"].dport in {22, 3389, 21, 1433}:
                brute_tracker[ip_to_check].append(now)
                if len(brute_tracker[ip_to_check]) > 10 and (now - brute_tracker[ip_to_check][0]) < 30:
                    alert = "BRUTE FORCE"
                    block_ip(ip_to_check, "Brute force attempt")
                    return

            # Beaconing (C2)
            if direction == "OUTGOING" and packet.haslayer("TCP") and packet["TCP"].flags == "S":
                key = (src, dst)
                beacon_tracker[key].append(now)
                if len(beacon_tracker[key]) >= 5:
                    intervals = [beacon_tracker[key][i+1] - beacon_tracker[key][i] for i in range(len(beacon_tracker[key])-1)]
                    if all(abs(i - intervals[0]) < 0.5 for i in intervals):
                        alert = "C2 BEACON"
                        block_ip(dst, "Potential C2 beacon")
                        return

            # ML anomaly
            if ml_detect(size, port if isinstance(port, int) else 0):
                alert = "ML ANOMALY"
                block_ip(ip_to_check, "ML anomaly detection")
                return

            # Reputation check (do it less frequently to avoid API rate limits)
            if direction == "INCOMING" and len(scan_tracker) % 10 == 0:
                score = get_reputation_score(ip_to_check)
                if score > 50:
                    alert = "BAD REPUTATION"
                    block_ip(ip_to_check, f"Reputation score {score}")
                    return

            # --- Application detection ---
            host = "N/A" # Default
            app = detect_application(ip_to_check, host, "")

            # --- GeoIP ---
            geo = get_geoip(ip_to_check)

            # Log normal packet
            log_event("PACKET", f"{src} → {dst} Port {port}")
            if log_callback:
                log_callback({
                    "direction": direction,
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "app": app,
                    "country": geo["country"],
                    "city": geo["city"],
                    "org": geo["org"],
                    "port": port,
                    "size": size,
                    "alert": alert
                })

    except Exception as e:
        print("Monitor Error:", e)

def start_firewall():
    global sniffer
    if sniffer is None or not sniffer.running:
        sniffer = AsyncSniffer(prn=monitor, store=False)
        sniffer.start()

def stop_firewall():
    global sniffer
    if sniffer:
        sniffer.stop()
        sniffer = None
