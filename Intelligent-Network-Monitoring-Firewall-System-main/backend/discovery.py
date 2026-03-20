# Network discovery
import subprocess
import xml.etree.ElementTree as ET
import sqlite3
from database import DB_NAME

def scan_network(network="192.168.1.0/24"):
    try:
        # Check if nmap is available
        result = subprocess.run(["nmap", "-sV", "-oX", "-", network], capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            print("Nmap error:", result.stderr)
            return
        
        if not result.stdout.strip():
            print("Nmap returned no output")
            return

        root = ET.fromstring(result.stdout)
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("CREATE TABLE IF NOT EXISTS assets (ip TEXT, hostname TEXT, os TEXT, open_ports TEXT, last_seen TEXT)")
        for host in root.findall("host"):
            ip = host.find("address[@addrtype='ipv4']").get("addr")
            hostname_elem = host.find("hostnames/hostname")
            hostname = hostname_elem.get("name") if hostname_elem is not None else ""
            os_elem = host.find("os/osmatch")
            os = os_elem.get("name") if os_elem is not None else ""
            ports = []
            for port in host.findall("ports/port"):
                if port.find("state").get("state") == "open":
                    ports.append(port.get("portid"))
            open_ports = ",".join(ports)
            cursor.execute("INSERT OR REPLACE INTO assets VALUES (?, ?, ?, ?, datetime('now'))",
                           (ip, hostname, os, open_ports))
        conn.commit()
        conn.close()
    except Exception as e:
        print("Discovery error:", e)