# SmartGuard - Intelligent Fraud Detection System

SmartGuard is a modular Flask + Machine Learning project that detects suspicious transactions and alerts users in real time.

## Project Structure

```text
SmartGuard/
├── app/
│   └── app.py
├── data/
│   └── transactions.csv
├── models/
│   └── fraud_model.pkl
├── src/
│   ├── data_preprocessing.py
│   ├── feature_engineering.py
│   ├── train_model.py
│   ├── detection.py
│   └── evaluation.py
├── templates/
│   ├── login.html
│   ├── dashboard.html
│   └── transactions.html
├── static/
│   └── style.css
└── README.md
```

## Features

- Secure user registration and login with password hashing.
- Session-based authentication and logout.
- Add and monitor transactions in SQLite.
- Fraud detection with risk score using Logistic Regression.
- Alert/flagging system for suspicious transactions.
- Dashboard stats (count, amount, fraud alerts).

## Setup

1. Create virtual environment:
   - `python -m venv .venv`
2. Activate it:
   - Windows PowerShell: `.venv\Scripts\Activate.ps1`
3. Install dependencies:
   - `pip install flask scikit-learn pandas`
4. Train the ML model:
   - `python src/train_model.py`
5. Run the Flask app:
   - `python app/app.py`
6. Open browser:
   - `http://127.0.0.1:5000`

## SQLite Database Schema

The app creates `smartguard.db` automatically using `init_db()` in `app/app.py`.

### `users`

- `id` INTEGER PRIMARY KEY AUTOINCREMENT
- `username` TEXT UNIQUE NOT NULL
- `password_hash` TEXT NOT NULL
- `created_at` TEXT DEFAULT CURRENT_TIMESTAMP

### `transactions`

- `id` INTEGER PRIMARY KEY AUTOINCREMENT
- `user_id` INTEGER NOT NULL (FK -> users.id)
- `amount` REAL NOT NULL
- `location` TEXT NOT NULL
- `merchant` TEXT NOT NULL
- `transaction_type` TEXT NOT NULL
- `risk_score` REAL NOT NULL DEFAULT 0
- `is_fraud` INTEGER NOT NULL DEFAULT 0
- `created_at` TEXT NOT NULL

## File-by-File Explanation

- `app/app.py`: Flask routes, authentication flow, sessions, SQLite logic, and alert handling.
- `src/data_preprocessing.py`: Reads and cleans training data from CSV.
- `src/feature_engineering.py`: Converts raw transaction fields into numeric ML features.
- `src/train_model.py`: Trains Logistic Regression model and saves it to `models/fraud_model.pkl`.
- `src/detection.py`: Loads model and predicts fraud probability/risk score for a transaction.
- `src/evaluation.py`: Returns model metrics (accuracy, precision, recall, F1, ROC-AUC).
- `templates/*.html`: Login/register, dashboard, and transaction views.
- `static/style.css`: UI styling.
- `data/transactions.csv`: Sample labeled dataset for training.

## Notes

- If `models/fraud_model.pkl` is missing, SmartGuard uses a safe heuristic fallback risk estimator.
- For production, set a strong `SMARTGUARD_SECRET` environment variable.
