"""
SmartGuard AI Assistant
Local AI assistant using Ollama.
"""

import sqlite3
from typing import Any

import requests
import os


class SmartGuardAI:
    def __init__(self) -> None:
        # Force l'offload GPU
        os.environ["OLLAMA_NUM_GPU"] = "999"


        self.model = "llama3.2"
        self.ollama_url = "http://localhost:11434/api/generate"
        self.memory: list[dict[str, str]] = []

        print("✅ SmartGuard AI using Ollama")

    def ask(self, db: sqlite3.Connection, user_id: int, role: str, message: str) -> dict[str, Any]:
        try:
            context = self._build_context(db, user_id, role)

            self.memory.append({
                "role": "user",
                "content": message
            })
            self.memory = self.memory[-10:]

            reply = self._ollama_reply(context)

            self.memory.append({
                "role": "assistant",
                "content": reply
            })
            self.memory = self.memory[-10:]

            return {
                "reply": reply,
                "risk_percent": context["fraud_rate_percent"],
                "alert_level": context["alert_level"],
                "suspicious_count": context["suspicious_count"],
                "transactions": context["tx_count"],
            }

        except Exception as e:
            print("❌ AI Assistant Error:", e)

            return {
                "reply": f"Assistant error: {str(e)}",
                "risk_percent": 0,
                "alert_level": "Unknown",
                "suspicious_count": 0,
                "transactions": 0,
            }

    def _build_context(self, db: sqlite3.Connection, user_id: int, role: str) -> dict[str, Any]:
        db.row_factory = sqlite3.Row

        if role == "admin":
            stats = db.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM users) AS users_count,
                    (SELECT COUNT(*) FROM transactions) AS tx_count,
                    (SELECT COUNT(*) FROM suspicious_transactions) AS suspicious_count,
                    (SELECT COUNT(*) FROM users WHERE is_blocked = 1) AS blocked_count
                """
            ).fetchone()
        else:
            stats = db.execute(
                """
                SELECT
                    1 AS users_count,
                    (SELECT COUNT(*) FROM transactions WHERE user_id = ?) AS tx_count,
                    (SELECT COUNT(*) FROM suspicious_transactions WHERE user_id = ?) AS suspicious_count,
                    (SELECT is_blocked FROM users WHERE id = ?) AS blocked_count
                """,
                (user_id, user_id, user_id),
            ).fetchone()

        tx_count = int(stats["tx_count"] or 0)
        suspicious_count = int(stats["suspicious_count"] or 0)

        fraud_rate = (suspicious_count / tx_count * 100) if tx_count else 0.0

        if fraud_rate >= 35:
            alert_level = "High Risk"
        elif fraud_rate >= 15:
            alert_level = "Medium Risk"
        else:
            alert_level = "Low Risk"

        return {
            "users_count": int(stats["users_count"] or 0),
            "tx_count": tx_count,
            "suspicious_count": suspicious_count,
            "blocked_count": int(stats["blocked_count"] or 0),
            "fraud_rate_percent": round(fraud_rate, 2),
            "alert_level": alert_level,
        }

    def _ollama_reply(self, context: dict[str, Any]) -> str:
        last_user_message = ""
        for item in reversed(self.memory):
            if item.get("role") == "user":
                last_user_message = item.get("content", "")
                break

        prompt = f"""
You are SmartGuard AI, an intelligent assistant inside a banking cybersecurity platform.

Current fraud system data:
- Total users: {context["users_count"]}
- Total transactions: {context["tx_count"]}
- Suspicious transactions: {context["suspicious_count"]}
- Fraud rate: {context["fraud_rate_percent"]}%
- Alert level: {context["alert_level"]}
- Blocked users: {context["blocked_count"]}

Conversation history:
{self.memory}

User's latest question:
{last_user_message}

Rules:
- If the user asks about fraud, banking, cybersecurity, suspicious transactions, risk, alerts, users, or transactions:
  use the fraud system data above.
- If the user asks a normal/general question:
  answer normally like ChatGPT.
- Do not mention fraud statistics unless they are relevant to the user's question.
- Do not repeat the same response.
- Answer in the same language as the user when possible.
- Keep the answer clear, natural, and useful.

Answer now:
"""

        response = requests.post(
            self.ollama_url,
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
            },
            timeout=120,
        )

        response.raise_for_status()
        data = response.json()

        return data["response"].strip()