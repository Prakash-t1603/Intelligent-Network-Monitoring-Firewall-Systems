# GeoIP lookup module
import requests
from cachetools import cached, TTLCache

# Cache results for 24 hours to avoid rate limits
cache = TTLCache(maxsize=1000, ttl=86400)

@cached(cache)
def get_geoip(ip):
    """Get geolocation data for an IP address"""
    try:
        # Use a free API (rate limited to 45 requests per minute)
        # In production, use a local MaxMind database
        if ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10."):
            return {
                "country": "Local",
                "city": "Private Network",
                "org": "Internal",
                "lat": 0,
                "lon": 0
            }
        
        url = f"http://ip-api.com/json/{ip}"
        response = requests.get(url, timeout=3)
        data = response.json()
        
        if data["status"] == "success":
            return {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "org": data.get("org", "Unknown"),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0)
            }
    except Exception as e:
        print(f"GeoIP Error for {ip}: {e}")
    
    return {
        "country": "Unknown",
        "city": "Unknown",
        "org": "Unknown",
        "lat": 0,
        "lon": 0
    }
