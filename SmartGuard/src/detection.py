"""
Fraud detection inference module.
Loads the trained model and predicts risk for new transactions.
"""

from __future__ import annotations

import pickle
from pathlib import Path
from typing import Any

try:
    from src.feature_engineering import build_single_features
except ImportError:
    from feature_engineering import build_single_features


class FraudDetector:
    def __init__(self, model_path: str):
        self.model_path = Path(model_path)
        self.model = self._load_model()

    def _load_model(self):
        if not self.model_path.exists():
            return None
        with open(self.model_path, "rb") as f:
            return pickle.load(f)

    def predict(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.model is None:
            # Safe heuristic fallback before the ML model is trained.
            amount = float(payload["amount"])
            risk = min(0.99, max(0.01, amount / 10000))
            if str(payload.get("location", "")).lower() == "unknown":
                risk = min(0.99, risk + 0.25)
            fraud_probability = float(risk)
        else:
            features = build_single_features(payload)
            fraud_probability = float(self.model.predict_proba(features)[0][1])
        is_fraud = fraud_probability >= 0.5
        return {
            "is_fraud": is_fraud,
            "risk_score": round(fraud_probability * 100, 2),
        }
