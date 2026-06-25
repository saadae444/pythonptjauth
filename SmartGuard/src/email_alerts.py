"""
SMTP email notifier for SmartGuard fraud alerts.
"""

from __future__ import annotations

import os
import smtplib
from email.mime.text import MIMEText
from typing import Any


class EmailNotifier:
    def __init__(self) -> None:
        self.smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER", "")
        self.smtp_password = os.getenv("SMTP_PASSWORD", "")
        self.from_email = os.getenv("ALERT_FROM_EMAIL", self.smtp_user)
        self.to_email = os.getenv("ALERT_TO_EMAIL", "attaosama750@gmail.com")

    def send_risk_alert(self, subject: str, payload: dict[str, Any]) -> bool:
        if not self.smtp_user or not self.smtp_password:
            return False
        body = (
            "SmartGuard Fraud Alert\n\n"
            f"User: {payload.get('username', '-')}\n"
            f"User Role: {payload.get('role', '-')}\n"
            f"Transaction Amount: {payload.get('amount', '-')}\n"
            f"Location: {payload.get('location', '-')}\n"
            f"Merchant: {payload.get('merchant', '-')}\n"
            f"Transaction Type: {payload.get('transaction_type', '-')}\n"
            f"Risk Level: {payload.get('fraud_level', '-')}\n"
            f"Fraud Probability: {payload.get('risk_score', '-')}%\n"
            f"Timestamp: {payload.get('timestamp', '-')}\n"
            f"Security Recommendation: {payload.get('recommendation', '-')}\n"
        )
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = self.from_email
        msg["To"] = self.to_email
        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=20) as server:
                server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.sendmail(self.from_email, [self.to_email], msg.as_string())
            return True
        except Exception:
            return False
