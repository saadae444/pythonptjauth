"""
Flask application entry point for SmartGuard.
Adds enterprise-grade fraud monitoring, account protection, admin controls,
map-based suspicious activity monitoring.
"""

from dotenv import load_dotenv

load_dotenv()

import os
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "smartguard.db"
MODEL_PATH = BASE_DIR / "models" / "fraud_model.pkl"

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.detection import FraudDetector
from src.ai_assistant import SmartGuardAI
from src.email_alerts import EmailNotifier

FRAUD_BLOCK_THRESHOLD = 5
LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCK_MINUTES = 15
SESSION_TIMEOUT_MINUTES = 20
ONLINE_WINDOW_MINUTES = 10


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def get_fraud_level(risk_score: float) -> str:
    if risk_score >= 80:
        return "High Risk"
    if risk_score >= 50:
        return "Medium Risk"
    return "Low Risk"


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    app.config["SECRET_KEY"] = os.getenv("SMARTGUARD_SECRET", "dev-unsafe-secret")
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=SESSION_TIMEOUT_MINUTES)

    detector = FraudDetector(str(MODEL_PATH))
    ai_assistant = SmartGuardAI()
    email_notifier = EmailNotifier()

    @app.before_request
    def before_request() -> None:
        g.db = get_db()
        if "user_id" in session:
            now = datetime.now(UTC)
            last_activity = parse_dt(session.get("last_activity"))
            if last_activity and now - last_activity > app.config["PERMANENT_SESSION_LIFETIME"]:
                session.clear()
                flash("Session expired due to inactivity. Please log in again.", "warning")
                return redirect(url_for("login"))

            session["last_activity"] = utc_now_iso()
            get_db().execute(
                "UPDATE users SET last_seen = ? WHERE id = ?",
                (session["last_activity"], session["user_id"]),
            )
            get_db().commit()
        return None

    @app.teardown_appcontext
    def teardown_db(exception: Exception | None) -> None:
        _ = exception
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.route("/")
    def home() -> Any:
        if "user_id" not in session:
            return redirect(url_for("login"))
        return redirect(url_for("dashboard"))

    @app.route("/register", methods=["GET", "POST"])
    def register() -> Any:
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Username and password are required.", "danger")
                return render_template("register.html")
            if len(password) < 8:
                flash("Password must contain at least 8 characters.", "danger")
                return render_template("register.html")

            db = get_db()
            existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                flash("Username already exists.", "warning")
                return render_template("register.html")

            password_hash = generate_password_hash(password)
            db.execute(
                """
                INSERT INTO users (username, password, password_hash, role, full_name, email, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    password_hash,
                    password_hash,
                    "client",
                    username.title(),
                    f"{username.replace(' ', '.')}@smartguard.local",
                    "Active",
                ),
            )
            db.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not username or not password:
                flash("Username and password cannot be empty.", "danger")
                return render_template("login.html")

            db = get_db()
            user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if user is None:
                flash("Invalid username or password.", "danger")
                return render_template("login.html")

            now = datetime.now(UTC)
            locked_until = parse_dt(user["locked_until"])
            if locked_until and locked_until > now:
                flash("Too many failed attempts. Try again later.", "danger")
                return render_template("login.html")

            blocked_until = parse_dt(user["blocked_until"])
            is_currently_blocked = bool(user["is_blocked"]) and (
                blocked_until is None or blocked_until > now
            )
            if is_currently_blocked:
                flash("Your account has been temporarily blocked due to suspicious activities.", "danger")
                return render_template("login.html")

            if not check_password_hash(user["password"], password):
                attempts = int(user["login_attempts"] or 0) + 1
                lock_until = None
                if attempts >= LOGIN_MAX_ATTEMPTS:
                    lock_until = (now + timedelta(minutes=LOGIN_LOCK_MINUTES)).isoformat()
                    attempts = 0
                db.execute(
                    "UPDATE users SET login_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, lock_until, user["id"]),
                )
                db.commit()
                flash("Invalid username or password.", "danger")
                return render_template("login.html")

            db.execute(
                "UPDATE users SET login_attempts = 0, locked_until = NULL, last_login = ?, last_seen = ? WHERE id = ?",
                (utc_now_iso(), utc_now_iso(), user["id"]),
            )
            db.commit()

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["last_activity"] = utc_now_iso()
            session.permanent = True

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("user_dashboard"))

        return render_template("login.html")

    @app.route("/logout")
    def logout() -> Any:
        session.clear()
        flash("Logged out successfully.", "info")
        return redirect(url_for("login"))

    @app.route("/ai/chat", methods=["POST"])
    @login_required
    def ai_chat() -> Any:
        payload = request.get_json(silent=True) or {}
        message = str(payload.get("message", "")).strip()
        if not message:
            return jsonify({"error": "Message is required."}), 400
        db = get_db()
        result = ai_assistant.ask(db, session["user_id"], session.get("role", "client"), message)
        db.execute(
            """
            INSERT INTO ai_chat_logs (user_id, role, message, response, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (session["user_id"], session.get("role", "client"), message, result["reply"], utc_now_iso()),
        )
        db.commit()
        return jsonify(result)

    @app.route("/dashboard")
    @login_required
    def dashboard() -> Any:
        if session.get("role") == "admin":
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("user_dashboard"))

    @app.route("/admin/dashboard")
    @role_required("admin")
    def admin_dashboard() -> Any:
        db = get_db()
        query = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip().lower()

        stats = db.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM users) AS total_users,
                (SELECT COUNT(*) FROM transactions) AS total_transactions,
                (SELECT COUNT(*) FROM suspicious_transactions) AS total_fraud_detections,
                (SELECT COUNT(*) FROM users WHERE is_blocked = 1) AS blocked_users
            """
        ).fetchone()

        online_threshold = (datetime.now(UTC) - timedelta(minutes=ONLINE_WINDOW_MINUTES)).isoformat()
        active_users_online = db.execute(
            "SELECT COUNT(*) AS c FROM users WHERE last_seen IS NOT NULL AND last_seen >= ?",
            (online_threshold,),
        ).fetchone()["c"]

        user_sql = """
            SELECT id, username, email, role, status, fraud_count, is_blocked, last_login, last_seen
            FROM users
            WHERE 1=1
        """
        params: list[Any] = []
        if query:
            user_sql += " AND username LIKE ?"
            params.append(f"%{query}%")
        if status_filter == "blocked":
            user_sql += " AND is_blocked = 1"
        elif status_filter == "suspicious":
            user_sql += " AND fraud_count > 0 AND is_blocked = 0"
        elif status_filter == "active":
            user_sql += " AND fraud_count = 0 AND is_blocked = 0"
        user_sql += " ORDER BY id DESC"
        users = db.execute(user_sql, params).fetchall()

        recent_suspicious = db.execute(
            """
            SELECT
                st.created_at,
                st.fraud_level,
                st.risk_score,
                st.reason,
                u.username,
                t.amount,
                t.location,
                t.merchant,
                t.transaction_type
            FROM suspicious_transactions st
            JOIN users u ON u.id = st.user_id
            JOIN transactions t ON t.id = st.transaction_id
            ORDER BY st.id DESC
            LIMIT 100
            """
        ).fetchall()

        all_transactions = db.execute(
            """
            SELECT
                t.id,
                u.username,
                t.amount,
                t.location,
                t.merchant,
                t.transaction_type,
                t.risk_score,
                t.is_fraud,
                t.fraud_level,
                t.created_at
            FROM transactions t
            JOIN users u ON u.id = t.user_id
            ORDER BY t.id DESC
            """
        ).fetchall()


        fraud_logs = db.execute(
            """
            SELECT
                fl.id,
                u.username,
                fl.action,
                fl.details,
                fl.created_at
            FROM fraud_logs fl
            LEFT JOIN users u ON u.id = fl.user_id
            ORDER BY fl.id DESC
            LIMIT 100
            """
        ).fetchall()

        return render_template(
            "admin_dashboard.html",
            stats=stats,
            active_users_online=active_users_online,
            users=users,
            recent_suspicious=recent_suspicious,
            all_transactions=all_transactions,
            fraud_logs=fraud_logs,
            username=session.get("username"),
            query=query,
            status_filter=status_filter,
        )

    @app.route("/admin/profile")
    @role_required("admin")
    def admin_profile() -> Any:
        db = get_db()
        admin = db.execute(
            """
            SELECT full_name, email, role, last_login, fraud_count, last_seen
            FROM users
            WHERE id = ?
            """,
            (session["user_id"],),
        ).fetchone()
        activity = db.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM fraud_logs) AS total_security_events,
                (SELECT COUNT(*) FROM suspicious_transactions) AS suspicious_events,
                (SELECT COUNT(*) FROM users WHERE is_blocked = 1) AS blocked_accounts
            """
        ).fetchone()
        return render_template("admin_profile.html", admin=admin, activity=activity, username=session["username"])

    @app.route("/admin/users/<int:user_id>/block", methods=["POST"])
    @role_required("admin")
    def block_user(user_id: int) -> Any:
        db = get_db()
        target = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        db.execute(
            "UPDATE users SET is_blocked = 1, blocked_until = ?, status = 'Blocked' WHERE id = ? AND role != 'admin'",
            ((datetime.now(UTC) + timedelta(days=1)).isoformat(), user_id),
        )
        log_fraud_event(db, user_id, "admin_block", "Account blocked manually by administrator")
        if target:
            email_notifier.send_risk_alert(
                "SmartGuard Alert - User Blocked",
                {
                    "username": target["username"],
                    "role": target["role"],
                    "fraud_level": "High Risk",
                    "risk_score": "N/A",
                    "timestamp": utc_now_iso(),
                    "recommendation": "Perform manual account verification and audit recent suspicious transactions.",
                },
            )
        db.commit()
        flash("User account blocked.", "warning")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/users/<int:user_id>/unblock", methods=["POST"])
    @role_required("admin")
    def unblock_user(user_id: int) -> Any:
        db = get_db()
        db.execute(
            """
            UPDATE users
            SET is_blocked = 0, blocked_until = NULL, status = CASE WHEN fraud_count > 0 THEN 'Suspicious' ELSE 'Active' END
            WHERE id = ? AND role != 'admin'
            """,
            (user_id,),
        )
        log_fraud_event(db, user_id, "admin_unblock", "Account unblocked manually by administrator")
        db.commit()
        flash("User account unblocked.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/user/dashboard")
    @role_required("client")
    def user_dashboard() -> Any:
        db = get_db()
        user_id = session["user_id"]
        user = db.execute("SELECT fraud_count, status FROM users WHERE id = ?", (user_id,)).fetchone()

        stats = db.execute(
            """
            SELECT
                COUNT(*) AS total_transactions,
                COALESCE(SUM(amount), 0) AS total_amount,
                SUM(CASE WHEN is_fraud = 1 THEN 1 ELSE 0 END) AS fraud_count
            FROM transactions
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        recent_transactions = db.execute(
            """
            SELECT amount, location, merchant, created_at, risk_score, is_fraud, fraud_level
            FROM transactions
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 8
            """,
            (user_id,),
        ).fetchall()

        return render_template(
            "user_dashboard.html",
            stats=stats,
            recent_transactions=recent_transactions,
            fraud_count_total=user["fraud_count"] or 0,
            user_status=user["status"] or "Active",
            username=session.get("username"),
        )

    @app.route("/transactions", methods=["GET", "POST"])
    @role_required("client")
    def transactions() -> Any:
        db = get_db()
        user_id = session["user_id"]

        if request.method == "POST":
            try:
                amount = float(request.form.get("amount", "0"))
            except ValueError:
                flash("Amount must be numeric.", "danger")
                return redirect(url_for("transactions"))

            location = request.form.get("location", "").strip()
            merchant = request.form.get("merchant", "").strip()
            transaction_type = request.form.get("transaction_type", "").strip()

            if amount <= 0:
                flash("Amount must be greater than 0.", "danger")
                return redirect(url_for("transactions"))
            if not location or not merchant or not transaction_type:
                flash("All transaction fields are required.", "danger")
                return redirect(url_for("transactions"))

            payload = {
                "amount": amount,
                "location": location,
                "merchant": merchant,
                "transaction_type": transaction_type,
                "timestamp": utc_now_iso(),
            }
            prediction = detector.predict(payload)
            risk_score = float(prediction["risk_score"])
            is_fraud = 1 if prediction["is_fraud"] else 0
            fraud_level = get_fraud_level(risk_score)

            cursor = db.execute(
                """
                INSERT INTO transactions (
                    user_id, amount, location, merchant, transaction_type,
                    risk_score, is_fraud, fraud_level, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, amount, location, merchant, transaction_type, risk_score, is_fraud, fraud_level, utc_now_iso()),
            )
            transaction_id = cursor.lastrowid

            if is_fraud:
                db.execute(
                    """
                    INSERT INTO suspicious_transactions (user_id, transaction_id, risk_score, fraud_level, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, transaction_id, risk_score, fraud_level, "Model marked transaction as suspicious", utc_now_iso()),
                )
                db.execute("UPDATE users SET fraud_count = fraud_count + 1 WHERE id = ?", (user_id,))
                user_state = db.execute("SELECT fraud_count FROM users WHERE id = ?", (user_id,)).fetchone()
                fraud_count = int(user_state["fraud_count"] or 0)
                account = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()

                new_status = "Suspicious"
                email_notifier.send_risk_alert(
                    "SmartGuard Alert - Fraud Detected",
                    {
                        "username": account["username"] if account else session.get("username"),
                        "role": account["role"] if account else "client",
                        "amount": amount,
                        "location": location,
                        "merchant": merchant,
                        "transaction_type": transaction_type,
                        "fraud_level": fraud_level,
                        "risk_score": f"{risk_score:.2f}",
                        "timestamp": utc_now_iso(),
                        "recommendation": "Review user behavior and enable additional verification for upcoming transactions.",
                    },
                )
                recent_count = db.execute(
                    """
                    SELECT COUNT(*) AS c
                    FROM suspicious_transactions
                    WHERE user_id = ? AND created_at >= ?
                    """,
                    (user_id, (datetime.now(UTC) - timedelta(hours=12)).isoformat()),
                ).fetchone()["c"]
                if recent_count >= 3:
                    email_notifier.send_risk_alert(
                        "SmartGuard Alert - Multiple Suspicious Transactions",
                        {
                            "username": account["username"] if account else session.get("username"),
                            "role": account["role"] if account else "client",
                            "amount": amount,
                            "location": location,
                            "merchant": merchant,
                            "transaction_type": transaction_type,
                            "fraud_level": "High Risk",
                            "risk_score": f"{risk_score:.2f}",
                            "timestamp": utc_now_iso(),
                            "recommendation": "Escalate to incident response and temporarily limit outgoing transactions.",
                        },
                    )
                if fraud_count >= FRAUD_BLOCK_THRESHOLD:
                    new_status = "Blocked"
                    db.execute(
                        "UPDATE users SET is_blocked = 1, blocked_until = ?, status = ? WHERE id = ?",
                        ((datetime.now(UTC) + timedelta(hours=24)).isoformat(), new_status, user_id),
                    )
                    log_fraud_event(
                        db,
                        user_id,
                        "auto_block",
                        f"Account auto-blocked after reaching fraud threshold ({fraud_count})",
                    )
                    email_notifier.send_risk_alert(
                        "SmartGuard Alert - Account Auto Blocked",
                        {
                            "username": account["username"] if account else session.get("username"),
                            "role": account["role"] if account else "client",
                            "amount": amount,
                            "location": location,
                            "merchant": merchant,
                            "transaction_type": transaction_type,
                            "fraud_level": "High Risk",
                            "risk_score": f"{risk_score:.2f}",
                            "timestamp": utc_now_iso(),
                            "recommendation": "Account reached fraud threshold. Keep blocked until manual compliance review is complete.",
                        },
                    )
                    session.clear()
                    db.commit()
                    flash("Your account has been temporarily blocked due to suspicious activities.", "danger")
                    return redirect(url_for("login"))
                else:
                    db.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, user_id))

                log_fraud_event(
                    db,
                    user_id,
                    "fraud_detected",
                    f"Suspicious transaction detected with score {risk_score:.2f} and level {fraud_level}",
                )
                flash(f"Fraud alert: risk score {risk_score:.2f} ({fraud_level}).", "danger")
            else:
                flash(f"Transaction recorded: risk score {risk_score:.2f} ({fraud_level}).", "success")

            db.commit()
            return redirect(url_for("transactions"))

        history = db.execute(
            """
            SELECT amount, location, merchant, transaction_type, risk_score, is_fraud, fraud_level, created_at
            FROM transactions WHERE user_id = ? ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()

        return render_template("transactions.html", history=history, username=session.get("username"))

    return app


def login_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapper


def role_required(required_role: str) -> Callable:
    def decorator(view_func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))
            if session.get("role") != required_role:
                flash("Access denied for this account role.", "danger")
                return redirect(url_for("dashboard"))
            return view_func(*args, **kwargs)

        return wrapper

    return decorator


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def _table_columns(cursor: sqlite3.Cursor, table_name: str) -> set[str]:
    rows = cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row[1] for row in rows}


def log_fraud_event(db: sqlite3.Connection, user_id: int, action: str, details: str) -> None:
    db.execute(
        "INSERT INTO fraud_logs (user_id, action, details, created_at) VALUES (?, ?, ?, ?)",
        (user_id, action, details, utc_now_iso()),
    )


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            password_hash TEXT,
            role TEXT NOT NULL DEFAULT 'client',
            full_name TEXT,
            email TEXT,
            fraud_count INTEGER NOT NULL DEFAULT 0,
            is_blocked INTEGER NOT NULL DEFAULT 0,
            blocked_until TEXT,
            status TEXT NOT NULL DEFAULT 'Active',
            login_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            last_login TEXT,
            last_seen TEXT
        );
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            location TEXT NOT NULL,
            merchant TEXT NOT NULL,
            transaction_type TEXT NOT NULL,
            risk_score REAL NOT NULL DEFAULT 0,
            is_fraud INTEGER NOT NULL DEFAULT 0,
            fraud_level TEXT NOT NULL DEFAULT 'Low Risk',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS suspicious_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            transaction_id INTEGER NOT NULL,
            risk_score REAL NOT NULL,
            fraud_level TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (transaction_id) REFERENCES transactions (id)
        );
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS fraud_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_chat_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            message TEXT NOT NULL,
            response TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """
    )

    user_columns = _table_columns(cursor, "users")
    migration_columns = {
        "password_hash": "TEXT",
        "full_name": "TEXT",
        "email": "TEXT",
        "fraud_count": "INTEGER NOT NULL DEFAULT 0",
        "is_blocked": "INTEGER NOT NULL DEFAULT 0",
        "blocked_until": "TEXT",
        "status": "TEXT NOT NULL DEFAULT 'Active'",
        "login_attempts": "INTEGER NOT NULL DEFAULT 0",
        "locked_until": "TEXT",
        "last_login": "TEXT",
        "last_seen": "TEXT",
    }
    for col, definition in migration_columns.items():
        if col not in user_columns:
            cursor.execute(f"ALTER TABLE users ADD COLUMN {col} {definition}")

    tx_columns = _table_columns(cursor, "transactions")
    if "fraud_level" not in tx_columns:
        cursor.execute("ALTER TABLE transactions ADD COLUMN fraud_level TEXT NOT NULL DEFAULT 'Low Risk'")

    if "password" not in user_columns and "password_hash" in user_columns:
        cursor.execute("ALTER TABLE users ADD COLUMN password TEXT")
    cursor.execute(
        """
        UPDATE users
        SET password = password_hash
        WHERE (password IS NULL OR password = '')
          AND password_hash IS NOT NULL
        """
    )
    cursor.execute(
        """
        UPDATE users
        SET password_hash = password
        WHERE (password_hash IS NULL OR password_hash = '')
          AND password IS NOT NULL
        """
    )
    cursor.execute("UPDATE users SET status = 'Active' WHERE status IS NULL OR status = ''")
    cursor.execute("UPDATE users SET role = 'client' WHERE role IS NULL OR role = ''")

    seed_default_accounts(cursor)
    conn.commit()
    conn.close()


def seed_default_accounts(cursor: sqlite3.Cursor) -> None:
    default_users = [
        ("oussamaatta", "oussama@2003", "admin", "Oussama Atta", "admin@smartguard.local"),
        ("saad ait", "saad@2006", "client", "Saad Ait", "saad@smartguard.local"),
    ]
    for username, plain_password, role, full_name, email in default_users:
        row = cursor.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        hashed = generate_password_hash(plain_password)
        if not row:
            cursor.execute(
                """
                INSERT INTO users (username, password, password_hash, role, full_name, email, status)
                VALUES (?, ?, ?, ?, ?, ?, 'Active')
                """,
                (username, hashed, hashed, role, full_name, email),
            )
        else:
            cursor.execute(
                """
                UPDATE users
                SET role = ?, full_name = COALESCE(full_name, ?), email = COALESCE(email, ?)
                WHERE username = ?
                """,
                (role, full_name, email, username),
            )


if __name__ == "__main__":
    init_db()
    app = create_app()
    app.run(debug=True)
