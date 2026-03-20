# Configuration settings
# API Keys (replace with your own)
ABUSE_API_KEY = "your_abuseipdb_key"
VT_API_KEY = "your_virustotal_key"
TELEGRAM_TOKEN = "your_telegram_bot_token"
TELEGRAM_CHAT_ID = "your_chat_id"

# Firewall settings
ML_CONTAMINATION = 0.05
BLOCKED_PORTS = {23, 445}
PORT_SCAN_THRESHOLD = 20
LOG_DB = "firewall_logs.db"

# JWT Secret
JWT_SECRET = "change_this_secret_key"
JWT_ALGORITHM = "HS256"