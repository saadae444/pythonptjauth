"""
Feature engineering module for SmartGuard transactions.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pandas as pd


def stable_hash(text: str, mod: int = 1000) -> int:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return int(digest, 16) % mod


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    features = pd.DataFrame(index=df.index)

    features["amount"] = df["amount"].astype(float)
    features["location_hash"] = df["location"].astype(str).apply(lambda x: stable_hash(x, 997))
    features["merchant_hash"] = df["merchant"].astype(str).apply(lambda x: stable_hash(x, 991))
    features["type_hash"] = df["transaction_type"].astype(str).apply(lambda x: stable_hash(x, 983))
    return features


def build_single_features(payload: dict[str, Any]) -> pd.DataFrame:
    df = pd.DataFrame(
        [
            {
                "amount": float(payload["amount"]),
                "location": str(payload["location"]),
                "merchant": str(payload["merchant"]),
                "transaction_type": str(payload["transaction_type"]),
            }
        ]
    )
    return build_features(df)
