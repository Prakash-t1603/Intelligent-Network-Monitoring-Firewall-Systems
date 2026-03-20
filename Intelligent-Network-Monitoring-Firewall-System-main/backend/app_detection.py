# Application detection module
import json
import os

APP_DB = "app_signatures.json"

def load_signatures():
    if os.path.exists(APP_DB):
        with open(APP_DB) as f:
            return json.load(f)
    return {"domains": {}, "ip_ranges": {}}

SIGNATURES = load_signatures()

def detect_application(ip, host, domain):
    # Domain-based
    for app, domains in SIGNATURES.get("domains", {}).items():
        if any(d in host or d in domain for d in domains):
            return app
    # IP range-based
    for app, ranges in SIGNATURES.get("ip_ranges", {}).items():
        if any(ip.startswith(prefix) for prefix in ranges):
            return app
    return "Unknown"