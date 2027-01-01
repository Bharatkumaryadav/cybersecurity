"""Sends email through the account set in .env (SMTP). Always encrypted."""
import smtplib
import ssl
from email.message import EmailMessage

import certifi

from .config import SMTP_FROM, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_USER

READY = bool(SMTP_HOST and SMTP_USER and SMTP_PASSWORD)


def send(to: str, subject: str, text: str):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = f"CyberSentinel <{SMTP_FROM}>", to, subject
    msg.set_content(text)
    safe = ssl.create_default_context(cafile=certifi.where())
    if SMTP_PORT == 465:
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15, context=safe)
    else:
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15)
    with server:
        if SMTP_PORT != 465:
            server.starttls(context=safe)
        server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(msg)
