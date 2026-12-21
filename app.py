import os, sqlite3, secrets, smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-before-deployment")
DB = os.environ.get("DATABASE_PATH", "zenith.sqlite3")

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def log(user_id, action, details=""):
    c=db(); c.execute("INSERT INTO activity_logs(user_id,action,details,created_at) VALUES(?,?,?,?)",
      (user_id,action,details,datetime.utcnow().isoformat())); c.commit(); c.close()

def init_db():
    c=db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player',
      suspended INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tournaments(id INTEGER PRIMARY KEY, title TEXT NOT NULL,
      game TEXT NOT NULL DEFAULT 'Free Fire', mode TEXT NOT NULL DEFAULT 'Squad',
      entry_fee INTEGER NOT NULL DEFAULT 0, prize TEXT DEFAULT '', start_at TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'upcoming');
    CREATE TABLE IF NOT EXISTS registrations(id INTEGER PRIMARY KEY, user_id INTEGER,
      tournament_id INTEGER, team_name TEXT DEFAULT '', status TEXT DEFAULT 'registered',
      UNIQUE(user_id,tournament_id));
    CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT,
      amount INTEGER, method TEXT, account TEXT, transaction_id TEXT, status TEXT DEFAULT 'pending',
      created_at TEXT);
    CREATE TABLE IF NOT EXISTS suspensions(id INTEGER PRIMARY KEY, user_id INTEGER, reason TEXT,
      ban_type TEXT, expires_at TEXT, active INTEGER DEFAULT 1, issued_by INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS activity_logs(id INTEGER PRIMARY KEY, user_id INTEGER,
      action TEXT, details TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS matches(id INTEGER PRIMARY KEY, tournament_id INTEGER,
      title TEXT, room_id TEXT, room_password TEXT, result TEXT);
    """)
    c.commit(); c.close()

def current_user():
    if "user_id" not in session: return None
    c=db(); u=c.execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone(); c.close()
    return u

def login_required(f):
    @wraps(f)
    def wrapper(*a,**kw):
        if not current_user(): flash("Please log in first."); return redirect(url_for("login"))
        return f(*a,**kw)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*a,**kw):
        u=current_user()
        if not u or u["role"]!="admin": flash("Admin access required."); return redirect(url_for("index"))
        return f(*a,**kw)
    return wrapper

@app.context_processor
def inject_user(): return {"me": current_user()}

@app.route("/")
def index():
    c=db(); ts=c.execute("SELECT * FROM tournaments ORDER BY id DESC").fetchall(); c.close()
    return render_template("index.html", tournaments=ts)

@app.route("/register",methods=["GET","POST"])
def register():
    if request.method=="POST":
        username=request.form["username"].strip(); email=request.form["email"].strip().lower()
        password=request.form["password"]
        if len(password)<8: flash("Password must be at least 8 characters."); return redirect(url_for("register"))
        try:
            c=db(); c.execute("INSERT INTO users(username,email,password,created_at) VALUES(?,?,?,?)",
              (username,email,generate_password_hash(password),datetime.utcnow().isoformat())); uid=c.execute("SELECT last_insert_rowid()").fetchone()[0]; c.commit(); c.close()
            log(uid,"account_registered"); flash("Account created. Please log in."); return redirect(url_for("login"))
        except sqlite3.IntegrityError: flash("Username or email already registered.")
    return render_template("register.html")

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        c=db(); u=c.execute("SELECT * FROM users WHERE email=?",(request.form["email"].lower(),)).fetchone(); c.close()
        if not u: flash("You are not registered. Please register first."); return redirect(url_for("register"))
        if not check_password_hash(u["password"],request.form["password"]): flash("Incorrect password.")
        elif u["suspended"]: flash("Your account is suspended. Contact administration.")
        else: session["user_id"]=u["id"]; log(u["id"],"login"); return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    uid=session.get("user_id"); session.clear()
    if uid: log(uid,"logout")
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    u=current_user(); c=db()
    regs=c.execute("SELECT t.* FROM tournaments t JOIN registrations r ON r.tournament_id=t.id WHERE r.user_id=?",(u["id"],)).fetchall()
    pays=c.execute("SELECT * FROM payments WHERE user_id=? ORDER BY id DESC",(u["id"],)).fetchall()
    c.close(); return render_template("dashboard.html", regs=regs, payments=pays)

@app.route("/tournament/<int:tid>/join",methods=["POST"])
@login_required
def join(tid):
    u=current_user()
    if u["suspended"]: flash("Suspended players cannot join tournaments."); return redirect(url_for("index"))
    c=db()
    try: c.execute("INSERT INTO registrations(user_id,tournament_id,team_name) VALUES(?,?,?)",(u["id"],tid,request.form.get("team_name","")))
    except sqlite3.IntegrityError: flash("You are already registered for this tournament.")
    else: c.commit(); log(u["id"],"tournament_joined",str(tid)); flash("Tournament registration submitted.")
    c.close(); return redirect(url_for("dashboard"))

@app.route("/wallet",methods=["GET","POST"])
@login_required
def wallet():
    if request.method=="POST":
        amount=int(request.form["amount"])
        if amount<=0: flash("Enter a valid amount."); return redirect(url_for("wallet"))
        c=db(); c.execute("INSERT INTO payments(user_id,kind,amount,method,account,transaction_id,created_at) VALUES(?,?,?,?,?,?,?)",
          (current_user()["id"],request.form["kind"],amount,request.form["method"],request.form["account"],request.form["transaction_id"],datetime.utcnow().isoformat()))
        c.commit(); c.close(); log(current_user()["id"],"wallet_request_submitted",request.form["kind"]); flash("Request submitted for admin review.")
        return redirect(url_for("dashboard"))
    return render_template("wallet.html")

@app.route("/admin")
@admin_required
def admin():
    c=db(); users=c.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    ts=c.execute("SELECT * FROM tournaments ORDER BY id DESC").fetchall()
    pays=c.execute("SELECT p.*,u.username FROM payments p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC").fetchall()
    logs=c.execute("SELECT a.*,u.username FROM activity_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100").fetchall()
    susp=c.execute("SELECT s.*,u.username FROM suspensions s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC").fetchall()
    c.close(); return render_template("admin.html",users=users,tournaments=ts,payments=pays,logs=logs,suspensions=susp)

@app.route("/admin/bootstrap",methods=["GET","POST"])
def bootstrap():
    c=db(); count=c.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]; c.close()
    if count: return "An admin already exists. Ask the existing admin to manage accounts.",403
    if request.method=="POST":
        c=db()
        c.execute("INSERT INTO users(username,email,password,role,created_at) VALUES(?,?,?,?,?)",
          (request.form["username"],request.form["email"].lower(),generate_password_hash(request.form["password"]),"admin",datetime.utcnow().isoformat()))
        c.commit(); c.close(); flash("Super Admin created. Log in now."); return redirect(url_for("login"))
    return render_template("bootstrap.html")

@app.route("/admin/tournament",methods=["POST"])
@admin_required
def create_tournament():
    c=db(); c.execute("INSERT INTO tournaments(title,game,mode,entry_fee,prize,start_at) VALUES(?,?,?,?,?,?)",
      (request.form["title"],request.form.get("game","Free Fire"),request.form["mode"],int(request.form["entry_fee"]),request.form.get("prize",""),request.form.get("start_at","")))
    c.commit(); c.close(); log(current_user()["id"],"tournament_created",request.form["title"]); return redirect(url_for("admin"))

@app.route("/admin/payment/<int:pid>/<decision>",methods=["POST"])
@admin_required
def payment_decision(pid,decision):
    if decision not in ("approved","rejected"): return "Invalid decision",400
    c=db(); c.execute("UPDATE payments SET status=? WHERE id=?",(decision,pid)); c.commit(); c.close()
    log(current_user()["id"],"payment_"+decision,str(pid)); return redirect(url_for("admin"))

@app.route("/admin/suspend/<int:uid>",methods=["POST"])
@admin_required
def suspend(uid):
    reason=request.form["reason"]; kind=request.form["ban_type"]; expires=request.form.get("expires_at","")
    c=db(); c.execute("UPDATE users SET suspended=1 WHERE id=?",(uid,))
    c.execute("INSERT INTO suspensions(user_id,reason,ban_type,expires_at,issued_by,created_at) VALUES(?,?,?,?,?,?)",
      (uid,reason,kind,expires,current_user()["id"],datetime.utcnow().isoformat())); c.commit(); c.close()
    log(current_user()["id"],"player_suspended",str(uid)); return redirect(url_for("admin"))

@app.route("/admin/unsuspend/<int:uid>",methods=["POST"])
@admin_required
def unsuspend(uid):
    c=db(); c.execute("UPDATE users SET suspended=0 WHERE id=?",(uid,)); c.execute("UPDATE suspensions SET active=0 WHERE user_id=?",(uid,)); c.commit(); c.close()
    log(current_user()["id"],"player_reactivated",str(uid)); return redirect(url_for("admin"))

@app.route("/admin/match",methods=["POST"])
@admin_required
def create_match():
    c=db(); c.execute("INSERT INTO matches(tournament_id,title,room_id,room_password,result) VALUES(?,?,?,?,?)",
      (int(request.form["tournament_id"]),request.form["title"],request.form.get("room_id",""),request.form.get("room_password",""),""))
    c.commit(); c.close(); return redirect(url_for("admin"))

if __name__=="__main__":
    init_db()
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=False)
