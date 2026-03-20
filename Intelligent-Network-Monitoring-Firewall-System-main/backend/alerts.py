# Alerting system
import requests
import smtplib
from config import TELEGRAM_TOKEN, TELEGRAM_CHAT_ID

def send_telegram(message):
    if not TELEGRAM_TOKEN:
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    data = {"chat_id": TELEGRAM_CHAT_ID, "text": message}
    try:
        requests.post(url, data=data)
    except:
        pass

def send_email(subject, body):
    # Implement with your SMTP settings
    pass