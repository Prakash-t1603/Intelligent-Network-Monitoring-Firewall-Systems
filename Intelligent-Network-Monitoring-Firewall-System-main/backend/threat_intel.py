# Threat intelligence integrations
import requests
from config import ABUSE_API_KEY, VT_API_KEY

def check_abuseipdb(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 30}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=3)
        return r.json()["data"]["abuseConfidenceScore"]
    except:
        return 0

def check_virustotal(ip):
    if not VT_API_KEY:
        return 0
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=3)
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return stats.get("malicious", 0)
    except:
        return 0

def get_reputation_score(ip):
    score = check_abuseipdb(ip)
    vt = check_virustotal(ip)
    # combine as you wish
    return max(score, vt * 10)   # example