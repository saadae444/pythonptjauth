"""
Model training script for SmartGuard fraud detection.
Usage:
    python src/train_model.py
"""

from __future__ import annotations

import pickle
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

try:
    from src.data_preprocessing import load_transactions
    from src.evaluation import evaluate_model
    from src.feature_engineering import build_features
except ImportError:
    from data_preprocessing import load_transactions
    from evaluation import evaluate_model
    from feature_engineering import build_features

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "transactions.csv"
MODEL_PATH = BASE_DIR / "models" / "fraud_model.pkl"


def train() -> None:
    data = load_transactions(DATA_PATH)
    x = build_features(data)
    y = data["is_fraud"].astype(int)

    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    model = LogisticRegression(max_iter=1000)
    model.fit(x_train, y_train)

    metrics = evaluate_model(model, x_test, y_test)
    print("Model evaluation:", metrics)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)

    print(f"Model saved to: {MODEL_PATH}")


if __name__ == "__main__":
    train()
