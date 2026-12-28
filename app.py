import os, secrets, sqlite3, time, uuid
from datetime import timedelta
from pathlib import Path
from flask import (Flask, abort, redirect, render_template_string, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash

# Secrets come from environment variables, never from this file.
SECRET_KEY = os.environ.get("SECRET_KEY")
PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")
if not SECRET_KEY or not PASSWORD_HASH:
    raise SystemExit("Set SECRET_KEY and ADMIN_PASSWORD_HASH first (see README).")

DATA = Path(os.environ.get("DATA_DIR", Path(__file__).parent / "data"))
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)
ALLOWED = {".mp3", ".wav", ".m4a", ".flac", ".ogg", ".aac"}
MAX_MB = 100
MAX_TOTAL_MB = 2000   # stops strangers filling your disk

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    # Cookies only travel over HTTPS unless you are testing locally.
    SESSION_COOKIE_SECURE=os.environ.get("LOCAL") != "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)

def db():
    con = sqlite3.connect(DATA / "site.db")
    con.row_factory = sqlite3.Row
    return con

with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS uploads(id INTEGER PRIMARY KEY, stored TEXT,
        original TEXT, name TEXT, email TEXT, notes TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP,
        done INTEGER DEFAULT 0)""")
    c.execute("CREATE TABLE IF NOT EXISTS fails(at REAL)")

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]
app.jinja_env.globals["csrf"] = csrf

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

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title>
<style>
body{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#1c1c1c}
input,textarea{display:block;width:100%;box-sizing:border-box;margin:4px 0 14px;padding:10px;font:inherit}
button{padding:10px 18px;font:inherit;cursor:pointer}
.card{border:1px solid #ddd;border-radius:8px;padding:14px;margin:12px 0}
audio{width:100%} form.inline{display:inline} .msg{background:#eef6ee;padding:10px;border-radius:6px}
</style><h1>{{ title }}</h1>{% if msg %}<p class="msg">{{ msg }}</p>{% endif %}"""

def page(body, title, msg="", **kw):
    return render_template_string(PAGE + body, title=title, msg=msg, **kw)

@app.route("/", methods=["GET", "POST"])
def upload():
    msg = ""
    if request.method == "POST":
        f = request.files.get("audio")
        ext = Path(f.filename).suffix.lower() if f and f.filename else ""
        used = sum(p.stat().st_size for p in UPLOADS.iterdir())
        if ext not in ALLOWED:
            msg = "Please choose an audio file: " + ", ".join(sorted(ALLOWED))
        elif used >= MAX_TOTAL_MB * 1024 * 1024:
            msg = "Uploads are full right now. Please try again later."
        else:
            stored = uuid.uuid4().hex + ext   # never trust the uploader's filename
            f.save(UPLOADS / stored)
            with db() as c:
                c.execute("INSERT INTO uploads(stored,original,name,email,notes) VALUES(?,?,?,?,?)",
                          (stored, f.filename[:200], request.form.get("name", "")[:100],
                           request.form.get("email", "")[:200], request.form.get("notes", "")[:2000]))
            msg = "Thanks, your audio was sent and is waiting for review."
    return page("""<form method="post" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Your name<input name="name" required maxlength="100"></label>
<label>Your email<input name="email" type="email" required maxlength="200"></label>
<label>What editing do you need?<textarea name="notes" rows="4" maxlength="2000"></textarea></label>
<label>Audio file (max {{ mb }} MB)<input name="audio" type="file" accept="audio/*" required></label>
<button>Upload</button></form>""", "Send us your audio", msg, mb=MAX_MB)

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        with db() as c:
            c.execute("DELETE FROM fails WHERE at < ?", (time.time() - 900,))
            fails = c.execute("SELECT COUNT(*) FROM fails").fetchone()[0]
        if fails >= 10:
            msg = "Too many wrong tries. Wait 15 minutes."
        elif check_password_hash(PASSWORD_HASH, request.form.get("password", "")):
            session.clear()
            session["admin"] = True
            session.permanent = True
            return redirect(url_for("review"))
        else:
            with db() as c:
                c.execute("INSERT INTO fails VALUES(?)", (time.time(),))
            msg = "Wrong password."
    return page("""<form method="post"><input type="hidden" name="csrf" value="{{ csrf() }}">
<label>Password<input type="password" name="password" required></label>
<button>Log in</button></form>""", "Reviewer login", msg)

def require_admin():
    if not session.get("admin"):
        abort(redirect(url_for("login")))

@app.route("/review")
def review():
    require_admin()
    with db() as c:
        rows = c.execute("SELECT * FROM uploads ORDER BY done, id DESC").fetchall()
    return page("""<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{ csrf() }}">
<button>Log out</button></form>
{% for r in rows %}<div class="card"><b>{{ r.name }}</b> ({{ r.email }}) · <b>{{ ['⏳ Waiting', '✅ Accepted', '❌ Declined'][r.done] }}</b>
<p>{{ r.original }} · {{ r.created }} UTC</p><p style="white-space:pre-wrap">{{ r.notes }}</p>
<audio controls preload="none" src="/file/{{ r.id }}"></audio>
<p><a href="/file/{{ r.id }}?download=1">Download</a></p>
{% for act, label in [('accept', 'Accept'), ('decline', 'Decline'), ('delete', 'Delete for good')] %}
<form class="inline" method="post" action="/{{ act }}/{{ r.id }}">
<input type="hidden" name="csrf" value="{{ csrf() }}"><button>{{ label }}</button></form>{% endfor %}
</div>{% else %}<p>No uploads yet.</p>{% endfor %}""", "Uploads", rows=rows)

def get_row(i):
    with db() as c:
        row = c.execute("SELECT * FROM uploads WHERE id=?", (i,)).fetchone()
    return row or abort(404)

@app.route("/file/<int:i>")
def file(i):
    require_admin()
    row = get_row(i)
    return send_from_directory(UPLOADS, row["stored"], download_name=row["original"],
                               as_attachment="download" in request.args)

def set_status(i, status):   # 0 waiting, 1 accepted, 2 declined
    require_admin()
    with db() as c:
        c.execute("UPDATE uploads SET done=? WHERE id=?", (status, i))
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
    (UPLOADS / get_row(i)["stored"]).unlink(missing_ok=True)
    with db() as c:
        c.execute("DELETE FROM uploads WHERE id=?", (i,))
    return redirect(url_for("review"))

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.errorhandler(413)
def too_big(e):
    return f"File too big. The limit is {MAX_MB} MB.", 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
