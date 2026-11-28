"""
Steqanoqrafiya veb tətbiqi (Flask).
Şəkil, WAV səs və video fayllarında mətn mesajı gizlətmək və çıxarmaq.

İşə salmaq:
    pip install -r requirements.txt
    python app.py
"""

import json
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import stego

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_ROOT = os.path.join(BASE_DIR, "uploads")
USER_FILE = os.path.join(BASE_DIR, "users.json")
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")

os.makedirs(UPLOAD_ROOT, exist_ok=True)


def load_secret_key() -> str:
    """
    Açar kodda yazılmır. Əvvəlcə SECRET_KEY mühit dəyişəninə baxırıq,
    yoxdursa təsadüfi açar yaradıb .secret_key faylında saxlayırıq
    (bu fayl .gitignore-dadır, GitHub-a getmir).
    """
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,  # 50 MB yükləmə limiti (DoS qoruması)
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# Hər növ üçün icazəli uzantılar, funksiyalar və nəticə faylının uzantısı
MEDIA = {
    "image": {
        "label": "Şəkil",
        "extensions": {"png", "jpg", "jpeg", "bmp"},
        "hide": stego.image_hide,
        "reveal": stego.image_reveal,
        "out_ext": "png",   # JPEG itkili olduğu üçün nəticə həmişə PNG
    },
    "audio": {
        "label": "Səs (WAV)",
        "extensions": {"wav"},
        "hide": stego.audio_hide,
        "reveal": stego.audio_reveal,
        "out_ext": "wav",
    },
    "video": {
        "label": "Video",
        "extensions": {"mp4", "avi", "mov", "mkv"},
        "hide": stego.video_hide,
        "reveal": stego.video_reveal,
        "out_ext": "avi",   # FFV1 itkisiz codec AVI konteynerində
    },
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 8


# ------------------------------------------------------------------ istifadəçilər

_users_lock = threading.Lock()


def load_users() -> dict:
    if not os.path.exists(USER_FILE):
        return {}
    with open(USER_FILE, encoding="utf-8") as f:
        return json.load(f).get("users", {})


def save_users(users: dict) -> None:
    # Əvvəl müvəqqəti fayla yazıb sonra əvəz edirik ki, fayl yarımçıq qalmasın
    tmp = USER_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"users": users}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, USER_FILE)


# ------------------------------------------------------------------ təhlükəsizlik

@app.before_request
def csrf_protect():
    """Hər POST sorğusunda formdakı token sessiyadakı ilə üst-üstə düşməlidir."""
    if request.method == "POST":
        token = session.get("csrf_token")
        sent = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, sent):
            abort(400, "CSRF token yanlışdır. Səhifəni yeniləyib yenidən cəhd edin.")


@app.context_processor
def inject_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"], "media": MEDIA}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
    return resp


# Sadə brute-force qoruması: bir IP-dən 5 dəqiqədə 10 uğursuz giriş cəhdi
_failed_logins: dict = {}
_failed_lock = threading.Lock()
MAX_ATTEMPTS, WINDOW = 10, 300


def too_many_attempts(ip: str) -> bool:
    now = time.time()
    with _failed_lock:
        attempts = [t for t in _failed_logins.get(ip, []) if now - t < WINDOW]
        _failed_logins[ip] = attempts
        return len(attempts) >= MAX_ATTEMPTS


def record_failure(ip: str) -> None:
    with _failed_lock:
        _failed_logins.setdefault(ip, []).append(time.time())


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            flash("Əvvəlcə daxil olun.", "error")
            return redirect(url_for("index"))
        return view(*args, **kwargs)
    return wrapper


def user_folder(username: str) -> str:
    """Hər istifadəçinin öz qovluğu var, başqasının fayllarına çıxışı yoxdur."""
    path = os.path.join(UPLOAD_ROOT, secure_filename(username))
    os.makedirs(path, exist_ok=True)
    return path


# ------------------------------------------------------------------ səhifələr

@app.route("/")
def index():
    return render_template("index.html", username=session.get("username"))


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not USERNAME_RE.match(username):
        flash("İstifadəçi adı 3-32 simvol olmalı və yalnız hərf, rəqəm, _ . - daxil etməlidir.", "error")
        return redirect(url_for("index"))
    if len(password) < MIN_PASSWORD_LEN:
        flash(f"Şifrə ən azı {MIN_PASSWORD_LEN} simvol olmalıdır.", "error")
        return redirect(url_for("index"))

    with _users_lock:
        users = load_users()
        if username.lower() in (u.lower() for u in users):
            flash("Bu istifadəçi adı artıq mövcuddur.", "error")
            return redirect(url_for("index"))
        users[username] = generate_password_hash(password)
        save_users(users)

    session.clear()  # session fixation-a qarşı
    session["username"] = username
    flash("Qeydiyyat uğurlu oldu!", "success")
    return redirect(url_for("index"))


@app.route("/login", methods=["POST"])
def login():
    ip = request.remote_addr or "unknown"
    if too_many_attempts(ip):
        flash("Çox sayda uğursuz cəhd. Bir neçə dəqiqə sonra yenidən yoxlayın.", "error")
        return redirect(url_for("index"))

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    stored_hash = load_users().get(username)

    if stored_hash and check_password_hash(stored_hash, password):
        session.clear()
        session["username"] = username
        return redirect(url_for("index"))

    record_failure(ip)
    # İstifadəçinin mövcud olub-olmadığını açıqlamayan ümumi mesaj
    flash("İstifadəçi adı və ya şifrə yanlışdır.", "error")
    return redirect(url_for("index"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/<kind>/<action>", methods=["POST"])
@login_required
def process(kind, action):
    if kind not in MEDIA or action not in ("hide", "reveal"):
        abort(404)
    cfg = MEDIA[kind]

    revealed = None
    download_name = None

    file = request.files.get("file")
    if not file or not file.filename:
        flash("Fayl seçilməyib.", "error")
        return redirect(url_for("index", _anchor=kind))

    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in cfg["extensions"]:
        allowed = ", ".join(sorted(cfg["extensions"])).upper()
        flash(f"Yalnız bu formatlar qəbul olunur: {allowed}.", "error")
        return redirect(url_for("index", _anchor=kind))

    # Yüklənən fayl müvəqqəti qovluqda emal olunur və dərhal silinir
    fd, tmp_in = tempfile.mkstemp(suffix="." + ext)
    os.close(fd)
    try:
        file.save(tmp_in)

        if action == "hide":
            message = request.form.get("message", "")
            out_name = f"{kind}_{uuid.uuid4().hex[:12]}.{cfg['out_ext']}"
            out_path = os.path.join(user_folder(session["username"]), out_name)
            try:
                cfg["hide"](tmp_in, out_path, message)
            except Exception:
                if os.path.exists(out_path):
                    os.remove(out_path)
                raise
            flash(f"Mesaj {cfg['label'].lower()} faylına gizlədildi.", "success")
            download_name = out_name
        else:
            revealed = cfg["reveal"](tmp_in)
            # Mesaj şablonda avtomatik escape olunur (XSS qoruması)
            flash("Gizli mesaj tapıldı.", "success")

    except stego.StegoError as e:
        flash(str(e), "error")
    except Exception:
        # Daxili xəta detalları istifadəçiyə göstərilmir, yalnız serverdə loglanır
        app.logger.exception("Emal xətası (%s/%s)", kind, action)
        flash("Fayl emal olunarkən gözlənilməz xəta baş verdi.", "error")
    finally:
        if os.path.exists(tmp_in):
            os.remove(tmp_in)

    return render_template("index.html", username=session["username"], active=kind,
                           revealed=revealed, download_name=download_name)


@app.route("/download/<path:filename>")
@login_required
def download(filename):
    # send_from_directory path traversal-a (../) qarşı qorunur
    return send_from_directory(user_folder(session["username"]), filename, as_attachment=True)


@app.errorhandler(413)
def too_large(_e):
    flash("Fayl çox böyükdür (maksimum 50 MB).", "error")
    return redirect(url_for("index"))


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", message=e.description), 400


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", message="Səhifə və ya fayl tapılmadı."), 404


if __name__ == "__main__":
    # debug rejimi yalnız FLASK_DEBUG=1 olduqda açılır, istehsalda heç vaxt açmayın
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
