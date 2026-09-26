#!/usr/bin/env python3
"""Check configured email addresses against the HaveIBeenPwned breachedaccount API.

Only NEW breaches (not seen in sentinel/state.json) are reported. Sends a
notification via Telegram and/or SMTP email if configured. Never prints or
logs the HIBP API key.
"""
import json
import os
import smtplib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.mime.text import MIMEText
from pathlib import Path

STATE_PATH = Path(__file__).resolve().parent.parent / "state.json"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
USER_AGENT = "sentinel-breach-monitor/1.0"


def load_state() -> dict:
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {}


def save_state(state: dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2, sort_keys=True))


def get_emails() -> list[str]:
    raw = os.environ.get("MONITORED_EMAILS", "")
    emails = [e.strip() for e in raw.split(",") if e.strip()]
    if not emails:
        raise SystemExit("MONITORED_EMAILS env var is empty; set a comma-separated list")
    return emails


def query_breaches(email: str, api_key: str) -> list[dict]:
    req = urllib.request.Request(
        HIBP_URL.format(email=urllib.parse_quote(email)),
        headers={"hibp-api-key": api_key, "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []  # no breaches found for this account
        if e.code == 429:
            retry_after = int(e.headers.get("Retry-After", "2"))
            time.sleep(retry_after + 1)
            return query_breaches(email, api_key)
        raise


def format_notification(new_findings: list[dict]) -> str:
    lines = ["Sentinel: yeni veri sızıntısı tespit edildi", ""]
    for f in new_findings:
        lines.append(f"- {f['email']}: {f['breach']['Name']} ({f['breach']['BreachDate']})")
        classes = ", ".join(f["breach"].get("DataClasses", []))
        lines.append(f"  Sızan veri türleri: {classes}")
    return "\n".join(lines)


def send_telegram(message: str) -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not (token and chat_id):
        return
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = json.dumps({"chat_id": chat_id, "text": message}).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=15)


def send_email(message: str) -> None:
    smtp_host = os.environ.get("SMTP_HOST")
    smtp_user = os.environ.get("SMTP_USER")
    smtp_pass = os.environ.get("SMTP_PASS")
    notify_to = os.environ.get("NOTIFY_EMAIL_TO")
    if not (smtp_host and smtp_user and smtp_pass and notify_to):
        return
    msg = MIMEText(message)
    msg["Subject"] = "Sentinel: yeni veri sızıntısı tespit edildi"
    msg["From"] = smtp_user
    msg["To"] = notify_to
    with smtplib.SMTP_SSL(smtp_host, int(os.environ.get("SMTP_PORT", "465"))) as server:
        server.login(smtp_user, smtp_pass)
        server.sendmail(smtp_user, [notify_to], msg.as_string())


def main() -> None:
    api_key = os.environ.get("HIBP_API_KEY")
    if not api_key:
        raise SystemExit("HIBP_API_KEY env var is required")

    state = load_state()
    emails = get_emails()
    new_findings = []

    for i, email in enumerate(emails):
        breaches = query_breaches(email, api_key)
        seen = set(state.get(email, []))
        for breach in breaches:
            name = breach["Name"]
            if name not in seen:
                new_findings.append({"email": email, "breach": breach})
                seen.add(name)
        state[email] = sorted(seen)
        if i < len(emails) - 1:
            time.sleep(1.6)  # HIBP rate limit (free tier: ~1 req/1.5s)

    save_state(state)

    if new_findings:
        message = format_notification(new_findings)
        print(message)
        send_telegram(message)
        send_email(message)
    else:
        print("Yeni sızıntı yok.")


if __name__ == "__main__":
    main()
