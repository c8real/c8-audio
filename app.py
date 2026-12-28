"""c8 audio: a free sound effects library with sign-in and admin approval."""
import os, re, secrets, sqlite3, time, uuid
from datetime import timedelta
from pathlib import Path
from flask import (Flask, abort, redirect, render_template_string, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# Secrets come from environment variables, never from this file.
SECRET_KEY = os.environ.get("SECRET_KEY")
PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")
if not SECRET_KEY or not PASSWORD_HASH:
    raise SystemExit("Set SECRET_KEY and ADMIN_PASSWORD_HASH first (see README).")

SITE = "c8 audio"
TABS = ["Impacts", "Whooshes", "UI", "Foley", "Ambience", "Voice", "Music"]  # edit me
ALLOWED = {".mp3", ".wav", ".m4a", ".flac", ".ogg", ".aac"}
MAX_MB = 20            # per file
MAX_TOTAL_MB = 300     # all files together
MAX_WAITING = 5        # unreviewed uploads allowed per user

DATA = Path(os.environ.get("DATA_DIR", Path(__file__).parent / "data"))
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("LOCAL") != "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)

def query(sql, args=()):
    con = sqlite3.connect(DATA / "sfx.db")
    con.row_factory = sqlite3.Row
    try:
        with con:
            return con.execute(sql, args).fetchall()
    finally:
        con.close()

query("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,
    username TEXT UNIQUE COLLATE NOCASE, pw TEXT, created REAL)""")
query("""CREATE TABLE IF NOT EXISTS sounds(id INTEGER PRIMARY KEY, stored TEXT, original TEXT,
    title TEXT, tab TEXT, user_id INTEGER, status INTEGER DEFAULT 0, downloads INTEGER DEFAULT 0)""")
query("CREATE TABLE IF NOT EXISTS fails(who TEXT, at REAL)")

# ---------- security ----------
def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not session.get("csrf") or not secrets.compare_digest(sent.encode(), session["csrf"].encode()):
            abort(400, "Form expired. Go back and reload the page.")

@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
    return r

def locked(who):
    query("DELETE FROM fails WHERE at < ?", (time.time() - 900,))
    return query("SELECT COUNT(*) n FROM fails WHERE who=?", (who,))[0]["n"] >= 10

def failed(who):
    query("INSERT INTO fails VALUES(?,?)", (who, time.time()))

def current_user():
    rows = query("SELECT * FROM users WHERE id=?", (session.get("uid"),))
    return rows[0] if rows else None

def require_admin():
    if not session.get("admin"):
        abort(redirect(url_for("admin_login")))

def sign_in(**who):
    session.clear()
    session.update(who)
    session.permanent = True

# ---------- layout ----------
LAYOUT = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }} · {{ site }}</title>
<style>
*{box-sizing:border-box} body{margin:0;background:#0b0b0f;color:#f2f2f5;font:15px/1.5 system-ui,sans-serif}
a{color:inherit;text-decoration:none}
nav{display:flex;gap:20px;align-items:center;flex-wrap:wrap;padding:16px max(16px,calc(50% - 490px));border-bottom:1px solid #22222b}
nav .logo{font-weight:800;font-size:20px;margin-right:auto} .logo span{color:#c6ff4a}
main{max-width:1012px;margin:auto;padding:28px 16px}
h1{font-size:clamp(28px,5vw,44px);letter-spacing:-1px;margin:0 0 6px} .sub{color:#9a9aa8;margin:0 0 22px}
.tabs{display:flex;gap:8px;overflow-x:auto;padding:4px 0 14px}
.tabs a{padding:7px 16px;border:1px solid #2c2c37;border-radius:99px;white-space:nowrap}
.tabs a.on{background:#f2f2f5;color:#0b0b0f;font-weight:600}
.row{display:grid;grid-template-columns:minmax(150px,1fr) minmax(220px,2fr) auto;gap:14px;align-items:center;padding:12px;border-bottom:1px solid #1d1d25;border-radius:8px}
.row:hover{background:#15151c} .row small{display:block;color:#9a9aa8} audio{width:100%;height:36px;color-scheme:dark}
input,select{width:100%;margin:5px 0 14px;padding:11px 14px;font:inherit;color:inherit;background:#15151c;border:1px solid #2c2c37;border-radius:10px}
input[type=checkbox]{width:auto;margin-right:8px}
button,.btn{display:inline-block;padding:9px 18px;font:inherit;font-weight:600;border:0;border-radius:99px;background:#c6ff4a;color:#0b0b0f;cursor:pointer}
button.ghost{background:#22222b;color:#f2f2f5} form.inline{display:inline}
.narrow{max-width:420px;margin:auto} .msg{background:#1c2412;border:1px solid #3d5220;padding:10px 14px;border-radius:10px}
.search{display:flex;gap:8px} .search input{margin:0 0 8px}
@media(max-width:640px){.row{grid-template-columns:1fr}}
</style>
<nav><a class="logo" href="/">c8<span>.</span>audio</a><a href="/">Browse</a><a href="/upload">Upload</a>
{% if session.admin %}<a href="/review">Review</a>{% endif %}
{% if session.admin or user %}<form class="inline" method="post" action="/logout">
<input type="hidden" name="csrf" value="{{ csrf() }}"><button class="ghost">Sign out{% if user %} {{ user.username }}{% endif %}</button></form>
{% else %}<a href="/signin">Sign in</a><a class="btn" href="/signup">Sign up</a>{% endif %}</nav>
<main>{% if msg %}<p class="msg">{{ msg }}</p>{% endif %}"""

def page(body, title, msg="", **kw):
    return render_template_string(LAYOUT + body + "</main>", title=title, msg=msg, site=SITE,
                                  user=current_user(), csrf=csrf, tabs=TABS, **kw)

# ---------- public library ----------
@app.route("/")
def browse():
    tab, q = request.args.get("tab", ""), request.args.get("q", "")[:60]
    sql = """SELECT s.*, u.username FROM sounds s JOIN users u ON u.id=s.user_id
             WHERE status=1 AND (?='' OR instr(lower(title), lower(?))>0)"""
    args = [q, q]
    if tab in TABS:
        sql += " AND tab=?"
        args.append(tab)
    rows = query(sql + " ORDER BY s.id DESC LIMIT 100", args)
    return page("""<h1>Free sound effects.</h1><p class="sub">Listen, download, create.</p>
<form class="search"><input type="hidden" name="tab" value="{{ tab }}">
<input name="q" value="{{ q }}" placeholder="Search sounds"><button>Search</button></form>
<div class="tabs"><a href="/" class="{{ 'on' if not tab }}">All</a>
{% for t in tabs %}<a href="/?tab={{ t }}" class="{{ 'on' if t==tab }}">{{ t }}</a>{% endfor %}</div>
{% for r in rows %}<div class="row"><div><b>{{ r.title }}</b><small>{{ r.tab }} · {{ r.username }} · {{ r.downloads }} downloads</small></div>
<audio controls preload="none" src="/sound/{{ r.id }}"></audio>
<a class="btn" href="/sound/{{ r.id }}?download=1">Download</a></div>
{% else %}<p class="sub">No sounds here yet.</p>{% endfor %}""", "Browse", rows=rows, tab=tab, q=q)

@app.route("/sound/<int:i>")
def sound(i):
    rows = query("SELECT * FROM sounds WHERE id=?", (i,))
    if not rows or (rows[0]["status"] != 1 and not session.get("admin")):
        abort(404)   # unapproved sounds are invisible to everyone but you
    r = rows[0]
    download = "download" in request.args
    if download:
        query("UPDATE sounds SET downloads=downloads+1 WHERE id=?", (i,))
    name = re.sub(r"[^\w -]", "", r["title"]).strip() or "sound"
    return send_from_directory(UPLOADS, r["stored"], as_attachment=download,
                               download_name=name + Path(r["stored"]).suffix)

# ---------- accounts ----------
AUTH = """<div class="narrow"><h1>{{ title }}</h1><form method="post">
<input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Username<input name="username" required maxlength="20" autocomplete="username"></label>
<label>Password<input type="password" name="password" required></label>
<button>{{ title }}</button></form></div>"""

@app.route("/signup", methods=["GET", "POST"])
def signup():
    msg = ""
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        recent = query("SELECT COUNT(*) n FROM users WHERE created > ?", (time.time() - 3600,))[0]["n"]
        if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", name):
            msg = "Username: 3 to 20 letters, numbers or _."
        elif len(pw) < 8:
            msg = "Password needs at least 8 characters."
        elif recent >= 20:
            msg = "Too many new accounts right now. Try again later."
        else:
            try:
                query("INSERT INTO users(username,pw,created) VALUES(?,?,?)",
                      (name, generate_password_hash(pw), time.time()))
            except sqlite3.IntegrityError:
                msg = "That username is taken."
            else:
                sign_in(uid=query("SELECT id FROM users WHERE username=?", (name,))[0]["id"])
                return redirect(url_for("upload"))
    return page(AUTH, "Sign up", msg)

@app.route("/signin", methods=["GET", "POST"])
def signin():
    msg = ""
    if request.method == "POST":
        name = request.form.get("username", "").strip()[:20]
        who = "user:" + name.lower()
        rows = query("SELECT * FROM users WHERE username=?", (name,))
        if locked(who):
            msg = "Too many wrong tries. Wait 15 minutes."
        elif rows and check_password_hash(rows[0]["pw"], request.form.get("password", "")):
            sign_in(uid=rows[0]["id"])
            return redirect(url_for("browse"))
        else:
            failed(who)
            msg = "Wrong username or password."
    return page(AUTH, "Sign in", msg)

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("browse"))

# ---------- uploading ----------
@app.route("/upload", methods=["GET", "POST"])
def upload():
    user = current_user()
    if not user:
        return redirect(url_for("signin"))
    msg = ""
    if request.method == "POST":
        f = request.files.get("audio")
        ext = Path(f.filename).suffix.lower() if f and f.filename else ""
        title, tab = request.form.get("title", "").strip()[:80], request.form.get("tab")
        used = sum(p.stat().st_size for p in UPLOADS.iterdir())
        waiting = query("SELECT COUNT(*) n FROM sounds WHERE user_id=? AND status=0", (user["id"],))[0]["n"]
        if ext not in ALLOWED or not title or tab not in TABS or not request.form.get("rights"):
            msg = "Add a title, pick a tab, tick the box and choose: " + ", ".join(sorted(ALLOWED))
        elif waiting >= MAX_WAITING:
            msg = "You already have sounds waiting for review."
        elif used >= MAX_TOTAL_MB * 1024 * 1024:
            msg = "The library is full right now."
        else:
            stored = uuid.uuid4().hex + ext
            f.save(UPLOADS / stored)
            query("INSERT INTO sounds(stored,original,title,tab,user_id) VALUES(?,?,?,?,?)",
                  (stored, f.filename[:200], title, tab, user["id"]))
            msg = "Sent! It will appear once it is approved."
    mine = query("SELECT * FROM sounds WHERE user_id=? ORDER BY id DESC", (user["id"],))
    return page("""<div class="narrow"><h1>Upload a sound</h1>
<form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Title<input name="title" required maxlength="80"></label>
<label>Tab<select name="tab">{% for t in tabs %}<option>{{ t }}</option>{% endfor %}</select></label>
<label>Audio file (max {{ mb }} MB)<input type="file" name="audio" accept="audio/*" required></label>
<p><label><input type="checkbox" name="rights" required>I made this, and anyone may download and use it for free.</label></p>
<button>Send for review</button></form>
{% if mine %}<h3>Your uploads</h3>{% for s in mine %}<p>{{ s.title }} · {{ ['Waiting', 'Approved', 'Declined'][s.status] }}</p>{% endfor %}{% endif %}</div>""",
                "Upload", msg, mine=mine, mb=MAX_MB)

# ---------- admin (only you) ----------
@app.route("/login", methods=["GET", "POST"])
def admin_login():
    msg = ""
    if request.method == "POST":
        if locked("admin"):
            msg = "Too many wrong tries. Wait 15 minutes."
        elif check_password_hash(PASSWORD_HASH, request.form.get("password", "")):
            sign_in(admin=True)
            return redirect(url_for("review"))
        else:
            failed("admin")
            msg = "Wrong password."
    return page("""<div class="narrow"><h1>Admin</h1><form method="post">
<input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Password<input type="password" name="password" required></label>
<button>Log in</button></form></div>""", "Admin", msg)

@app.route("/review")
def review():
    require_admin()
    rows = query("""SELECT s.*, u.username FROM sounds s JOIN users u ON u.id=s.user_id
                    ORDER BY status!=0, s.id DESC""")
    return page("""<h1>Review</h1>{% for r in rows %}<div class="row">
<div><b>{{ r.title }}</b><small>{{ r.tab }} · {{ r.username }} · {{ ['⏳ Waiting', '✅ Approved', '❌ Declined'][r.status] }}</small></div>
<audio controls preload="none" src="/sound/{{ r.id }}"></audio><div>
{% for act, label in [('accept', 'Accept'), ('decline', 'Decline'), ('delete', 'Delete')] %}
<form class="inline" method="post" action="/{{ act }}/{{ r.id }}"><input type="hidden" name="csrf" value="{{ csrf() }}">
<button class="{{ '' if act=='accept' else 'ghost' }}">{{ label }}</button></form>{% endfor %}</div></div>
{% else %}<p class="sub">Nothing to review.</p>{% endfor %}""", "Review", rows=rows)

def set_status(i, status):
    require_admin()
    query("UPDATE sounds SET status=? WHERE id=?", (status, i))
    return redirect(url_for("review"))

@app.post("/accept/<int:i>")
def accept(i):
    return set_status(i, 1)

@app.post("/decline/<int:i>")
def decline(i):
    return set_status(i, 2)

@app.post("/delete/<int:i>")
def delete(i):
    require_admin()
    for r in query("SELECT stored FROM sounds WHERE id=?", (i,)):
        (UPLOADS / r["stored"]).unlink(missing_ok=True)
    query("DELETE FROM sounds WHERE id=?", (i,))
    return redirect(url_for("review"))

@app.errorhandler(413)
def too_big(e):
    return f"File too big. The limit is {MAX_MB} MB.", 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
