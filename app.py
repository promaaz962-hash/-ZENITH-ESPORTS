import os
import re
import sqlite3
import secrets
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from werkzeug.security import generate_password_hash, check_password_hash


# ============================================================
# ZENITH ESPORTS - Flask + SQLite backend
# ============================================================

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]

DB = os.environ.get("DATABASE_PATH", "zenith.sqlite3")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)

DEPOSIT_METHODS = {"JazzCash"}
WITHDRAWAL_METHODS = {"JazzCash", "Bank Transfer"}


def now():
    return datetime.utcnow().replace(microsecond=0)


def db():
    folder = os.path.dirname(os.path.abspath(DB))
    os.makedirs(folder, exist_ok=True)
    connection = sqlite3.connect(DB, timeout=20)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def log(user_id, action, details=""):
    c = db()
    c.execute(
        """INSERT INTO activity_logs(user_id, action, details, created_at)
           VALUES (?, ?, ?, ?)""",
        (user_id, action, str(details)[:500], now().isoformat()),
    )
    c.commit()
    c.close()


def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'player',
        suspended INTEGER NOT NULL DEFAULT 0,
        coins INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tournaments (
        id INTEGER PRIMARY KEY,
        title TEXT NOT NULL,
        game TEXT NOT NULL DEFAULT 'Free Fire',
        mode TEXT NOT NULL DEFAULT 'Squad',
        entry_fee INTEGER NOT NULL DEFAULT 0,
        prize TEXT DEFAULT '',
        start_at TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'upcoming',
        description TEXT DEFAULT '',
        max_players INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS registrations (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        tournament_id INTEGER NOT NULL,
        team_name TEXT DEFAULT '',
        status TEXT DEFAULT 'registered',
        created_at TEXT DEFAULT '',
        UNIQUE(user_id, tournament_id),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(tournament_id) REFERENCES tournaments(id)
    );

    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        amount INTEGER NOT NULL,
        method TEXT NOT NULL,
        account TEXT NOT NULL,
        transaction_id TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL,
        reviewed_at TEXT DEFAULT '',
        reviewed_by INTEGER,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS suspensions (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        reason TEXT NOT NULL,
        ban_type TEXT NOT NULL DEFAULT 'temporary',
        expires_at TEXT DEFAULT '',
        active INTEGER NOT NULL DEFAULT 1,
        issued_by INTEGER,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS matches (
        id INTEGER PRIMARY KEY,
        tournament_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        room_id TEXT DEFAULT '',
        room_password TEXT DEFAULT '',
        result TEXT DEFAULT '',
        created_at TEXT DEFAULT '',
        FOREIGN KEY(tournament_id) REFERENCES tournaments(id)
    );

    CREATE TABLE IF NOT EXISTS teams (
        id INTEGER PRIMARY KEY,
        name TEXT UNIQUE NOT NULL,
        owner_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS team_members (
        id INTEGER PRIMARY KEY,
        team_id INTEGER NOT NULL,
        user_id INTEGER UNIQUE NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(team_id) REFERENCES teams(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS wallet_ledger (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        amount INTEGER NOT NULL,
        entry_type TEXT NOT NULL,
        note TEXT DEFAULT '',
        payment_id INTEGER,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS password_otps (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        otp_hash TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS tournament_results (
        id INTEGER PRIMARY KEY,
        tournament_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        position INTEGER NOT NULL,
        points INTEGER NOT NULL DEFAULT 0,
        kills INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        UNIQUE(tournament_id, user_id),
        FOREIGN KEY(tournament_id) REFERENCES tournaments(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    """)

    # Add columns if this database was made by an older app.py.
    migrations = [
        ("users", "coins", "INTEGER NOT NULL DEFAULT 0"),
        ("tournaments", "description", "TEXT DEFAULT ''"),
        ("tournaments", "max_players", "INTEGER NOT NULL DEFAULT 0"),
        ("registrations", "created_at", "TEXT DEFAULT ''"),
        ("payments", "reviewed_at", "TEXT DEFAULT ''"),
        ("payments", "reviewed_by", "INTEGER"),
        ("matches", "created_at", "TEXT DEFAULT ''"),
    ]
    for table, column, definition in migrations:
        existing = {
            row["name"] for row in c.execute(f"PRAGMA table_info({table})")
        }
        if column not in existing:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    c.commit()
    c.close()


def expire_suspensions(user_id):
    c = db()
    current_time = now().isoformat()
    c.execute("""
        UPDATE suspensions
        SET active = 0
        WHERE user_id = ? AND active = 1
          AND ban_type = 'temporary'
          AND expires_at <> '' AND expires_at <= ?
    """, (user_id, current_time))
    active = c.execute(
        "SELECT 1 FROM suspensions WHERE user_id=? AND active=1 LIMIT 1",
        (user_id,),
    ).fetchone()
    c.execute(
        "UPDATE users SET suspended=? WHERE id=?",
        (1 if active else 0, user_id),
    )
    c.commit()
    c.close()


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    expire_suspensions(user_id)
    c = db()
    user = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    c.close()
    return user


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please log in first.")
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user["role"] != "admin":
            flash("Admin access required.")
            return redirect(url_for("index"))
        return func(*args, **kwargs)
    return wrapper


def send_otp_email(destination, otp):
    host = os.environ.get("SMTP_HOST")
    username = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM", username or "")
    port = int(os.environ.get("SMTP_PORT", "587"))

    if not all([host, username, password, sender]):
        raise RuntimeError("SMTP email settings are not configured.")

    message = EmailMessage()
    message["Subject"] = "ZENITH ESPORTS password reset code"
    message["From"] = sender
    message["To"] = destination
    message.set_content(
        f"Your ZENITH ESPORTS password reset code is {otp}.\n"
        "It expires in 10 minutes. Do not share this code with anyone."
    )

    with smtplib.SMTP(host, port, timeout=20) as server:
        server.starttls()
        server.login(username, password)
        server.send_message(message)


@app.context_processor
def inject_user():
    return {"me": current_user()}


# ============================================================
# PUBLIC PAGES AND PLAYER ACCOUNTS
# ============================================================

@app.route("/")
def index():
    c = db()
    tournaments = c.execute(
        "SELECT * FROM tournaments ORDER BY id DESC"
    ).fetchall()
    c.close()
    return render_template("index.html", tournaments=tournaments)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            flash("Username must be 3-24 characters: letters, numbers or underscore.")
            return redirect(url_for("register"))

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return redirect(url_for("register"))

        c = db()
        try:
            c.execute(
                """INSERT INTO users(username,email,password,created_at)
                   VALUES(?,?,?,?)""",
                (username, email, generate_password_hash(password), now().isoformat()),
            )
            user_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            c.commit()
        except sqlite3.IntegrityError:
            c.rollback()
            flash("Username or email is already registered.")
            return redirect(url_for("register"))
        finally:
            c.close()

        log(user_id, "account_registered")
        flash("Account created. Please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        c = db()
        user = c.execute(
            "SELECT * FROM users WHERE email=?", (email,)
        ).fetchone()
        c.close()

        if not user:
            flash("You are not registered. Please register first.")
            return redirect(url_for("register"))

        if not check_password_hash(user["password"], password):
            flash("Incorrect password.")
        elif user["suspended"]:
            flash("Your account is suspended. Contact administration.")
        else:
            session.clear()
            session["user_id"] = user["id"]
            log(user["id"], "login")
            return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    session.clear()
    if user_id:
        log(user_id, "logout")
    return redirect(url_for("index"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        c = db()
        user = c.execute(
            "SELECT * FROM users WHERE email=?", (email,)
        ).fetchone()

        if user:
            otp = f"{secrets.randbelow(1000000):06d}"
            c.execute(
                """INSERT INTO password_otps
                   (user_id,otp_hash,expires_at,created_at)
                   VALUES(?,?,?,?)""",
                (
                    user["id"],
                    generate_password_hash(otp),
                    (now() + timedelta(minutes=10)).isoformat(),
                    now().isoformat(),
                ),
            )
            c.commit()
            c.close()

            try:
                send_otp_email(email, otp)
            except Exception:
                app.logger.exception("Could not send password reset email")
                flash("Email service is not configured or could not send the code.")
                return redirect(url_for("forgot_password"))

            flash("A 6-digit password reset code has been sent to your email.")
            return redirect(url_for("reset_password", email=email))

        c.close()
        flash("If the email is registered, a reset code would be sent.")

    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    email = request.args.get("email", "").strip().lower()

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        otp = request.form.get("otp", "").strip()
        password = request.form.get("password", "")

        if len(password) < 8:
            flash("New password must be at least 8 characters.")
            return render_template("reset_password.html", email=email)

        c = db()
        user = c.execute(
            "SELECT id FROM users WHERE email=?", (email,)
        ).fetchone()

        record = None
        if user:
            record = c.execute("""
                SELECT * FROM password_otps
                WHERE user_id=? AND used=0
                ORDER BY id DESC LIMIT 1
            """, (user["id"],)).fetchone()

        valid = (
            user is not None
            and record is not None
            and record["attempts"] < 5
            and record["expires_at"] > now().isoformat()
            and check_password_hash(record["otp_hash"], otp)
        )

        if not valid:
            if record:
                c.execute(
                    "UPDATE password_otps SET attempts=attempts+1 WHERE id=?",
                    (record["id"],),
                )
                c.commit()
            c.close()
            flash("The code is invalid or expired. Request a new code.")
            return render_template("reset_password.html", email=email)

        c.execute(
            "UPDATE users SET password=? WHERE id=?",
            (generate_password_hash(password), user["id"]),
        )
        c.execute(
            "UPDATE password_otps SET used=1 WHERE id=?",
            (record["id"],),
        )
        c.commit()
        c.close()

        log(user["id"], "password_reset")
        flash("Password changed. Please log in.")
        return redirect(url_for("login"))

    return render_template("reset_password.html", email=email)


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    c = db()

    registrations = c.execute("""
        SELECT t.* FROM tournaments t
        JOIN registrations r ON r.tournament_id=t.id
        WHERE r.user_id=? ORDER BY t.id DESC
    """, (user["id"],)).fetchall()

    payments = c.execute(
        "SELECT * FROM payments WHERE user_id=? ORDER BY id DESC",
        (user["id"],),
    ).fetchall()

    ledger = c.execute(
        "SELECT * FROM wallet_ledger WHERE user_id=? ORDER BY id DESC LIMIT 20",
        (user["id"],),
    ).fetchall()

    team = c.execute("""
        SELECT t.* FROM teams t
        JOIN team_members m ON m.team_id=t.id
        WHERE m.user_id=?
    """, (user["id"],)).fetchone()

    c.close()
    return render_template(
        "dashboard.html",
        regs=registrations,
        payments=payments,
        ledger=ledger,
        team=team,
        user=user,
    )


# ============================================================
# TOURNAMENTS, MATCHES AND RESULTS
# ============================================================

@app.route("/tournament/<int:tid>")
def tournament_detail(tid):
    c = db()
    tournament = c.execute(
        "SELECT * FROM tournaments WHERE id=?", (tid,)
    ).fetchone()
    matches = c.execute(
        "SELECT * FROM matches WHERE tournament_id=? ORDER BY id DESC",
        (tid,),
    ).fetchall()
    results = c.execute("""
        SELECT r.*,u.username FROM tournament_results r
        JOIN users u ON u.id=r.user_id
        WHERE r.tournament_id=? ORDER BY r.position ASC
    """, (tid,)).fetchall()
    c.close()

    if not tournament:
        abort(404)

    return render_template(
        "tournament.html",
        tournament=tournament,
        matches=matches,
        results=results,
    )


@app.route("/tournament/<int:tid>/join", methods=["POST"])
@login_required
def join(tid):
    user = current_user()

    if user["suspended"]:
        flash("Suspended players cannot join tournaments.")
        return redirect(url_for("index"))

    c = db()
    tournament = c.execute(
        "SELECT * FROM tournaments WHERE id=?", (tid,)
    ).fetchone()

    if not tournament or tournament["status"] != "upcoming":
        c.close()
        flash("This tournament is not open for registration.")
        return redirect(url_for("index"))

    if tournament["max_players"] > 0:
        count = c.execute(
            "SELECT COUNT(*) FROM registrations WHERE tournament_id=?",
            (tid,),
        ).fetchone()[0]
        if count >= tournament["max_players"]:
            c.close()
            flash("This tournament is full.")
            return redirect(url_for("tournament_detail", tid=tid))

    try:
        c.execute("""
            INSERT INTO registrations
            (user_id,tournament_id,team_name,status,created_at)
            VALUES(?,?,?,?,?)
        """, (
            user["id"],
            tid,
            request.form.get("team_name", "").strip(),
            "registered",
            now().isoformat(),
        ))
        c.commit()
        log(user["id"], "tournament_joined", str(tid))
        flash("Tournament registration submitted.")
    except sqlite3.IntegrityError:
        flash("You are already registered for this tournament.")
    finally:
        c.close()

    return redirect(url_for("dashboard"))


# ============================================================
# TEAMS
# ============================================================

@app.route("/teams", methods=["GET", "POST"])
@login_required
def teams():
    user = current_user()
    c = db()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if len(name) < 3 or len(name) > 40:
            c.close()
            flash("Team name must be between 3 and 40 characters.")
            return redirect(url_for("teams"))

        try:
            c.execute(
                "INSERT INTO teams(name,owner_id,created_at) VALUES(?,?,?)",
                (name, user["id"], now().isoformat()),
            )
            team_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            c.execute(
                "INSERT INTO team_members(team_id,user_id,created_at) VALUES(?,?,?)",
                (team_id, user["id"], now().isoformat()),
            )
            c.commit()
            c.close()
            log(user["id"], "team_created", name)
            flash("Team created.")
        except sqlite3.IntegrityError:
            c.rollback()
            flash("Team name already exists or you already belong to a team.")
        c.close()
        return redirect(url_for("teams"))

    my_team = c.execute("""
        SELECT t.* FROM teams t
        JOIN team_members m ON m.team_id=t.id
        WHERE m.user_id=?
    """, (user["id"],)).fetchone()

    members = c.execute("""
        SELECT u.username, u.email
        FROM users u
        JOIN team_members m ON m.user_id=u.id
        WHERE m.team_id=?
    """, (my_team["id"],)).fetchall() if my_team else []

    c.close()
    return render_template("teams.html", team=my_team, members=members)


@app.route("/wallet", methods=["GET", "POST"])
@login_required
def wallet():
    user = current_user()

    if request.method == "POST":
        kind = request.form.get("kind", "")
        method = request.form.get("method", "")
        amount = int(request.form.get("amount", "0"))
        account = request.form.get("account", "").strip()
        transaction_id = request.form.get("transaction_id", "").strip()

        allowed = DEPOSIT_METHODS if kind == "deposit" else WITHDRAWAL_METHODS

        if method not in allowed or amount <= 0 or not account:
            flash("Please check your payment details.")
            return redirect(url_for("wallet"))

        if kind == "withdrawal" and amount > user["coins"]:
            flash("Insufficient coins.")
            return redirect(url_for("wallet"))

        c = db()
        c.execute("""
            INSERT INTO payments
            (user_id, kind, amount, method, account,
             transaction_id, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
        """, (
            user["id"], kind, amount, method, account,
            transaction_id, now().isoformat()
        ))
        c.commit()
        c.close()

        log(user["id"], "wallet_request", f"{kind} {amount}")
        flash("Your request has been submitted for admin approval.")
        return redirect(url_for("wallet"))

    c = db()
    payments = c.execute("""
        SELECT * FROM payments
        WHERE user_id=?
        ORDER BY id DESC
    """, (user["id"],)).fetchall()
    c.close()

    return render_template("wallet.html", payments=payments, user=user)


@app.route("/leaderboard")
def leaderboard():
    c = db()
    players = c.execute("""
        SELECT u.username, u.coins,
        (SELECT COUNT(*) FROM tournament_results r
         WHERE r.user_id=u.id AND r.position=1) AS wins
        FROM users u
        WHERE u.role='player'
        ORDER BY wins DESC, u.coins DESC
    """).fetchall()
    c.close()

    return render_template("leaderboard.html", players=players)


@app.route("/admin")
@login_required
@admin_required
def admin():
    c = db()

    users = c.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    tournaments = c.execute(
        "SELECT * FROM tournaments ORDER BY id DESC"
    ).fetchall()

    payments = c.execute("""
        SELECT payments.*, users.username, users.email
        FROM payments
        JOIN users ON users.id=payments.user_id
        ORDER BY payments.id DESC
    """).fetchall()

    suspensions = c.execute("""
        SELECT suspensions.*, users.username
        FROM suspensions
        JOIN users ON users.id=suspensions.user_id
        ORDER BY suspensions.id DESC
    """).fetchall()

    matches = c.execute(
        "SELECT * FROM matches ORDER BY id DESC"
    ).fetchall()

    logs = c.execute(
        "SELECT * FROM activity_logs ORDER BY id DESC LIMIT 100"
    ).fetchall()

    c.close()

    return render_template(
        "admin.html",
        users=users,
        tournaments=tournaments,
        payments=payments,
        suspensions=suspensions,
        matches=matches,
        logs=logs
    )


@app.errorhandler(413)
def too_large(error):
    return "File is too large.", 413


init_db()

if __name__ == "__main__":
    app.run(debug=False)
