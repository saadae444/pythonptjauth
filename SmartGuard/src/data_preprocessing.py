"""
Data loading and cleaning utilities for SmartGuard.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd


def load_transactions(csv_path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    return clean_transactions(df)


def clean_transactions(df: pd.DataFrame) -> pd.DataFrame:
    data = df.copy()
    data = data.dropna(subset=["amount", "location", "merchant", "transaction_type", "is_fraud"])
    data["amount"] = pd.to_numeric(data["amount"], errors="coerce")
    data = data.dropna(subset=["amount"])
    data["amount"] = data["amount"].clip(lower=0)
    data["is_fraud"] = data["is_fraud"].astype(int)
    return data
