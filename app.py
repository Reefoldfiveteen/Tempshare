#!/usr/bin/env python3
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
import traceback
from datetime import datetime
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

HOST = os.environ.get("TEMPSHARE_HOST", "127.0.0.1")
PORT = int(os.environ.get("TEMPSHARE_PORT", "8088"))
DATA_DIR = Path(os.environ.get("TEMPSHARE_DATA_DIR", "/var/lib/tempshare"))
FILES_DIR = DATA_DIR / "files"
TMP_DIR = DATA_DIR / "tmp"
DB_PATH = DATA_DIR / "tempshare.sqlite3"
MAX_FILE_BYTES = int(os.environ.get("TEMPSHARE_MAX_FILE_BYTES", str(250 * 1024 * 1024)))
MAX_STORAGE_BYTES = int(os.environ.get("TEMPSHARE_MAX_STORAGE_BYTES", str(15 * 1024 * 1024 * 1024)))
CHUNK_BYTES = int(os.environ.get("TEMPSHARE_CHUNK_BYTES", str(8 * 1024 * 1024)))
UPLOADS_PER_IP_HOUR = int(os.environ.get("TEMPSHARE_UPLOADS_PER_IP_HOUR", "5"))
UPLOAD_BYTES_PER_IP_HOUR = int(os.environ.get("TEMPSHARE_UPLOAD_BYTES_PER_IP_HOUR", str(1024 * 1024 * 1024)))
INCOMPLETE_TTL_SECONDS = int(os.environ.get("TEMPSHARE_INCOMPLETE_TTL_SECONDS", "3600"))
SESSION_TTL_SECONDS = int(os.environ.get("TEMPSHARE_SESSION_TTL_SECONDS", str(12 * 3600)))
LOCK = threading.Lock()
PREVIEW_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".csv": "text/plain; charset=utf-8",
    ".json": "text/plain; charset=utf-8",
    ".pdf": "application/pdf",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
}


def now_ts():
    return int(time.time())


def format_wib(ts):
    return datetime.fromtimestamp(int(ts), ZoneInfo("Asia/Jakarta")).strftime("%d %b %Y %H:%M WIB")


def format_bytes(n):
    n = float(n)
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(n)} B"
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def clean_filename(name):
    name = (name or "file").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch >= " " and ch != "\x7f").strip()
    if not name:
        name = "file"
    return name[:180]


def sha256_hex(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def password_hash(password, salt_hex):
    salt = bytes.fromhex(salt_hex)
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    with db_connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS uploads (
                upload_id TEXT PRIMARY KEY,
                token TEXT UNIQUE,
                filename TEXT NOT NULL,
                size INTEGER NOT NULL,
                received INTEGER NOT NULL DEFAULT 0,
                storage_name TEXT,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                password_salt TEXT,
                password_hash TEXT,
                max_downloads INTEGER NOT NULL DEFAULT 0,
                download_count INTEGER NOT NULL DEFAULT 0,
                delete_token_hash TEXT NOT NULL,
                client_ip TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_events (
                ip TEXT NOT NULL,
                kind TEXT NOT NULL,
                ts INTEGER NOT NULL,
                bytes INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_uploads_token ON uploads(token)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_uploads_expires ON uploads(expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_ip_ts ON rate_events(ip, ts)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                username TEXT PRIMARY KEY,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_login_at INTEGER
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                csrf_token TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "username" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN username TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase ON users(username COLLATE NOCASE) WHERE username IS NOT NULL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS email_otps (
                email TEXT PRIMARY KEY,
                code_salt TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                last_sent_at INTEGER NOT NULL
            )
            """
        )
        upload_columns = {row[1] for row in conn.execute("PRAGMA table_info(uploads)").fetchall()}
        if "owner_email" not in upload_columns:
            conn.execute("ALTER TABLE uploads ADD COLUMN owner_email TEXT")
        if "login_required" not in upload_columns:
            conn.execute("ALTER TABLE uploads ADD COLUMN login_required INTEGER NOT NULL DEFAULT 0")
        if "permanent" not in upload_columns:
            conn.execute("ALTER TABLE uploads ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0")
        if "deleted_at" not in upload_columns:
            conn.execute("ALTER TABLE uploads ADD COLUMN deleted_at INTEGER")
        if "deleted_reason" not in upload_columns:
            conn.execute("ALTER TABLE uploads ADD COLUMN deleted_reason TEXT")


def delete_upload_files(row):
    if row["storage_name"]:
        try:
            (FILES_DIR / row["storage_name"]).unlink(missing_ok=True)
        except OSError:
            pass
    try:
        (TMP_DIR / f"{row['upload_id']}.part").unlink(missing_ok=True)
    except OSError:
        pass


def mark_upload_gone(conn, row, status, reason, ts=None):
    ts = ts or now_ts()
    delete_upload_files(row)
    conn.execute(
        "UPDATE uploads SET status=?, storage_name=NULL, deleted_at=?, deleted_reason=?, updated_at=? WHERE upload_id=?",
        (status, ts, reason, ts, row["upload_id"]),
    )


def cleanup():
    ts = now_ts()
    with LOCK:
        with db_connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM uploads
                WHERE (status='ready' AND permanent=0 AND expires_at <= ?)
                   OR (status='uploading' AND updated_at <= ?)
                   OR (status='ready' AND max_downloads > 0 AND download_count >= max_downloads)
                """,
                (ts, ts - INCOMPLETE_TTL_SECONDS),
            ).fetchall()
            for row in rows:
                if row["status"] == "ready" and int(row["max_downloads"]) > 0 and int(row["download_count"]) >= int(row["max_downloads"]):
                    mark_upload_gone(conn, row, "maxed", "max_downloads", ts)
                elif row["status"] == "uploading":
                    mark_upload_gone(conn, row, "expired", "incomplete_expired", ts)
                else:
                    mark_upload_gone(conn, row, "expired", "expired", ts)
            conn.execute("DELETE FROM rate_events WHERE ts < ?", (ts - 86400,))


def cleanup_loop():
    while True:
        try:
            cleanup()
        except Exception:
            pass
        time.sleep(60)


def storage_used(conn, ts):
    row = conn.execute(
        "SELECT COALESCE(SUM(size),0) AS total FROM uploads WHERE status IN ('uploading','ready') AND (permanent=1 OR expires_at > ?)",
        (ts,),
    ).fetchone()
    return int(row["total"])


def client_ip(handler):
    remote = handler.client_address[0]
    if remote in ("127.0.0.1", "::1"):
        cf_ip = handler.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()[:64]
        forwarded = handler.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    return remote


def check_rate_limit(conn, ip, size, ts):
    row = conn.execute(
        "SELECT COUNT(*) AS c, COALESCE(SUM(bytes),0) AS b FROM rate_events WHERE ip=? AND kind='init' AND ts >= ?",
        (ip, ts - 3600),
    ).fetchone()
    if int(row["c"]) >= UPLOADS_PER_IP_HOUR:
        return "Batas upload per jam tercapai. Coba lagi nanti."
    if int(row["b"]) + size > UPLOAD_BYTES_PER_IP_HOUR:
        return "Batas total ukuran upload per jam tercapai. Coba lagi nanti."
    return None


def create_admin_user(conn, username, password):
    ts = now_ts()
    salt_hex = secrets.token_hex(16)
    conn.execute(
        """
        INSERT INTO admin_users(username, password_salt, password_hash, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET password_salt=excluded.password_salt,
            password_hash=excluded.password_hash, updated_at=excluded.updated_at
        """,
        (username, salt_hex, password_hash(password, salt_hex), ts, ts),
    )


def verify_admin(conn, username, password):
    row = conn.execute("SELECT * FROM admin_users WHERE username=?", (username,)).fetchone()
    if not row:
        return False
    actual = password_hash(password, row["password_salt"]) if password else ""
    return hmac.compare_digest(actual, row["password_hash"])


def login_rate_limited(conn, ip, ts):
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM rate_events WHERE ip=? AND kind='login_fail' AND ts >= ?",
        (ip, ts - 900),
    ).fetchone()
    return int(row["c"]) >= 5


def record_login_fail(conn, ip, ts):
    conn.execute("INSERT INTO rate_events(ip, kind, ts, bytes) VALUES (?, 'login_fail', ?, 0)", (ip, ts))


def create_admin_session(conn, username):
    ts = now_ts()
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO admin_sessions(token_hash, username, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (sha256_hex(token), username, csrf, ts, ts + SESSION_TTL_SECONDS),
    )
    return token, csrf


def parse_cookies(handler):
    cookies = {}
    header = handler.headers.get("Cookie", "")
    for part in header.split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            cookies[key] = value
    return cookies


def get_admin_session(handler):
    token = parse_cookies(handler).get("tempshare_admin", "")
    if not token:
        return None
    ts = now_ts()
    with db_connect() as conn:
        row = conn.execute("SELECT * FROM admin_sessions WHERE token_hash=?", (sha256_hex(token),)).fetchone()
        if not row:
            return None
        if int(row["expires_at"]) <= ts:
            conn.execute("DELETE FROM admin_sessions WHERE token_hash=?", (sha256_hex(token),))
            return None
        return row


def session_cookie_header(handler, token):
    proto = handler.headers.get("X-Forwarded-Proto", "")
    secure = "; Secure" if proto == "https" or handler.headers.get("CF-Connecting-IP") else ""
    return f"tempshare_admin={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}{secure}"


def clear_cookie_header(handler):
    proto = handler.headers.get("X-Forwarded-Proto", "")
    secure = "; Secure" if proto == "https" or handler.headers.get("CF-Connecting-IP") else ""
    return f"tempshare_admin=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"


def csrf_ok(session, form):
    return bool(session and hmac.compare_digest(form.get("csrf", ""), session["csrf_token"]))


def normalize_email(email):
    return (email or "").strip().lower()[:254]


def valid_email(email):
    if len(email) > 254 or email.count("@") != 1:
        return False
    local, domain = email.split("@", 1)
    return bool(local and "." in domain and not domain.startswith(".") and not domain.endswith(".") and " " not in email)


def normalize_username(username):
    return (username or "").strip()[:32]


def valid_username(username):
    return bool(username and username.lower() != "admin" and re.match(r"^[A-Za-z0-9._-]{3,32}$", username))


def create_user(conn, email, username, password):
    ts = now_ts()
    salt_hex = secrets.token_hex(16)
    conn.execute(
        """
        INSERT INTO users(email, username, password_salt, password_hash, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'unverified', ?, ?)
        """,
        (email, username, salt_hex, password_hash(password, salt_hex), ts, ts),
    )


def verify_user(conn, identifier, password):
    if valid_email(identifier):
        row = conn.execute("SELECT * FROM users WHERE email=?", (normalize_email(identifier),)).fetchone()
    else:
        row = conn.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (normalize_username(identifier),)).fetchone()
    if not row:
        return False, None
    actual = password_hash(password, row["password_salt"]) if password else ""
    return hmac.compare_digest(actual, row["password_hash"]), row


def create_user_session(conn, user_id):
    ts = now_ts()
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO user_sessions(token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (sha256_hex(token), user_id, csrf, ts, ts + SESSION_TTL_SECONDS),
    )
    conn.execute("UPDATE users SET last_login_at=?, updated_at=? WHERE id=?", (ts, ts, user_id))
    return token, csrf


def get_user_session(handler):
    token = parse_cookies(handler).get("tempshare_user", "")
    if not token:
        return None
    ts = now_ts()
    token_hash = sha256_hex(token)
    with db_connect() as conn:
        row = conn.execute(
            """
            SELECT s.token_hash, s.user_id, s.csrf_token, s.created_at, s.expires_at,
                   u.email, u.username, u.status
            FROM user_sessions s JOIN users u ON u.id=s.user_id
            WHERE s.token_hash=?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        if int(row["expires_at"]) <= ts or row["status"] != "active":
            conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (token_hash,))
            return None
        return row


def user_cookie_header(handler, token):
    proto = handler.headers.get("X-Forwarded-Proto", "")
    secure = "; Secure" if proto == "https" or handler.headers.get("CF-Connecting-IP") else ""
    return f"tempshare_user={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}{secure}"


def clear_user_cookie_header(handler):
    proto = handler.headers.get("X-Forwarded-Proto", "")
    secure = "; Secure" if proto == "https" or handler.headers.get("CF-Connecting-IP") else ""
    return f"tempshare_user=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"


def current_actor(handler):
    admin = get_admin_session(handler)
    if admin:
        return {"kind": "admin", "label": admin["username"], "email": admin["username"], "username": admin["username"], "csrf": admin["csrf_token"], "session": admin}
    user = get_user_session(handler)
    if user:
        return {"kind": "user", "label": user["username"] or user["email"], "email": user["email"], "username": user["username"], "csrf": user["csrf_token"], "session": user}
    return None


def upload_status_label(row):
    if row["status"] == "ready" and int(row["permanent"] or 0):
        return "Permanen"
    labels = {
        "ready": "Aktif",
        "uploading": "Upload berjalan",
        "expired": "Expired",
        "deleted": "Dihapus",
        "maxed": "Batas download habis",
    }
    return labels.get(row["status"], row["status"])


def preview_mime(filename):
    return PREVIEW_MIME.get(Path(filename or "").suffix.lower())


def upload_expiry_label(row):
    if int(row["permanent"] or 0):
        return "Permanen"
    return format_wib(row["expires_at"])


def user_files(actor):
    cleanup()
    owners = []
    for value in (actor.get("email"), actor.get("username"), actor.get("label")):
        if value and value not in owners:
            owners.append(value)
    if not owners:
        return []
    placeholders = ",".join("?" for _ in owners)
    with db_connect() as conn:
        return conn.execute(
            f"SELECT * FROM uploads WHERE owner_email IN ({placeholders}) ORDER BY created_at DESC LIMIT 100",
            tuple(owners),
        ).fetchall()


def public_base_url(handler):
    host = handler.headers.get("Host", "").strip()
    if not host:
        return ""
    proto = handler.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
    if proto not in ("http", "https"):
        proto = "https" if handler.headers.get("CF-Connecting-IP") else "http"
    return f"{proto}://{host}"


def share_url(base_url, token):
    path = f"/d/{quote(token)}"
    return f"{base_url}{path}" if base_url else path


def safe_next(value):
    value = value or "/"
    if value.startswith("/") and not value.startswith("//") and "\n" not in value and "\r" not in value:
        return value
    return "/"


def load_smtp_config():
    config = {
        "host": os.environ.get("TEMPSHARE_SMTP_HOST", ""),
        "port": os.environ.get("TEMPSHARE_SMTP_PORT", "587"),
        "username": os.environ.get("TEMPSHARE_SMTP_USERNAME", ""),
        "password": os.environ.get("TEMPSHARE_SMTP_PASSWORD", ""),
        "from": os.environ.get("TEMPSHARE_SMTP_FROM", ""),
        "tls": os.environ.get("TEMPSHARE_SMTP_TLS", "1"),
    }
    env_file = Path(os.environ.get("TEMPSHARE_SMTP_ENV_FILE", "/etc/tempshare/smtp.env"))
    try:
        if env_file.exists():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                mapping = {
                    "TEMPSHARE_SMTP_HOST": "host",
                    "TEMPSHARE_SMTP_PORT": "port",
                    "TEMPSHARE_SMTP_USERNAME": "username",
                    "TEMPSHARE_SMTP_PASSWORD": "password",
                    "TEMPSHARE_SMTP_FROM": "from",
                    "TEMPSHARE_SMTP_TLS": "tls",
                }
                if key in mapping:
                    config[mapping[key]] = value
    except OSError:
        pass
    return config


def smtp_configured(config=None):
    config = config or load_smtp_config()
    return bool(config["host"] and config["username"] and config["password"] and "your-" not in config["username"] and "ISI_" not in config["password"])


def send_otp_email(email, code):
    config = load_smtp_config()
    if not smtp_configured(config):
        raise RuntimeError("Layanan email belum dikonfigurasi.")
    port = int(config["port"] or "587")
    sender = config["from"] or config["username"]
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = email
    msg["Subject"] = "Kode OTP TempShare"
    msg.set_content(
        f"Kode OTP TempShare kamu: {code}\n\n"
        "Kode ini berlaku 10 menit. Kalau kamu tidak merasa mendaftar, abaikan email ini.\n"
    )
    if port == 465:
        with smtplib.SMTP_SSL(config["host"], port, timeout=20, context=ssl.create_default_context()) as smtp:
            smtp.login(config["username"], config["password"])
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(config["host"], port, timeout=20) as smtp:
            if config["tls"] not in ("0", "false", "False"):
                smtp.starttls(context=ssl.create_default_context())
            smtp.login(config["username"], config["password"])
            smtp.send_message(msg)


def create_and_send_otp(conn, email):
    ts = now_ts()
    row = conn.execute("SELECT * FROM email_otps WHERE email=?", (email,)).fetchone()
    if row and int(row["last_sent_at"]) > ts - 60:
        raise RuntimeError("Tunggu 1 menit sebelum meminta kode baru.")
    code = f"{secrets.randbelow(1000000):06d}"
    salt = secrets.token_hex(16)
    code_hash = sha256_hex(salt + code)
    conn.execute(
        """
        INSERT INTO email_otps(email, code_salt, code_hash, expires_at, attempts, created_at, last_sent_at)
        VALUES (?, ?, ?, ?, 0, ?, ?)
        ON CONFLICT(email) DO UPDATE SET code_salt=excluded.code_salt, code_hash=excluded.code_hash,
            expires_at=excluded.expires_at, attempts=0, last_sent_at=excluded.last_sent_at
        """,
        (email, salt, code_hash, ts + 600, ts, ts),
    )
    conn.commit()
    try:
        send_otp_email(email, code)
    except Exception:
        conn.execute("DELETE FROM email_otps WHERE email=?", (email,))
        conn.commit()
        raise


def verify_otp(conn, email, code):
    ts = now_ts()
    row = conn.execute("SELECT * FROM email_otps WHERE email=?", (email,)).fetchone()
    if not row:
        return False, "Kode OTP tidak ditemukan. Minta kode baru."
    if int(row["expires_at"]) <= ts:
        conn.execute("DELETE FROM email_otps WHERE email=?", (email,))
        return False, "Kode OTP sudah kedaluwarsa. Minta kode baru."
    if int(row["attempts"]) >= 5:
        conn.execute("DELETE FROM email_otps WHERE email=?", (email,))
        return False, "Terlalu banyak percobaan. Minta kode baru."
    actual = sha256_hex(row["code_salt"] + (code or "").strip())
    if not hmac.compare_digest(actual, row["code_hash"]):
        conn.execute("UPDATE email_otps SET attempts=attempts+1 WHERE email=?", (email,))
        return False, "Kode OTP salah."
    conn.execute("DELETE FROM email_otps WHERE email=?", (email,))
    return True, ""


class TempShareHandler(BaseHTTPRequestHandler):
    server_version = "TempShare/1.0"
    sys_version = ""

    def log_message(self, format, *args):
        return

    def send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, status, body, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def send_redirect(self, location, extra_headers=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.send_security_headers()
        self.end_headers()

    def read_body(self, limit):
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > limit:
            raise ValueError("Body too large")
        return self.rfile.read(length) if length else b""

    def read_json(self):
        body = self.read_body(64 * 1024)
        return json.loads(body.decode("utf-8") or "{}")

    def read_form(self):
        body = self.read_body(16 * 1024)
        parsed = parse_qs(body.decode("utf-8"), keep_blank_values=True)
        return {k: v[0] if v else "" for k, v in parsed.items()}

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            actor = current_actor(self)
            if not actor:
                return self.send_html(200, landing_html())
            return self.send_html(200, index_html(actor, user_files(actor), public_base_url(self)))
        if path == "/healthz":
            return self.send_json(200, {"ok": True})
        if path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_security_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/login":
            actor = current_actor(self)
            if actor and actor["kind"] == "admin":
                return self.send_redirect("/admin")
            if actor and actor["kind"] == "user":
                return self.send_redirect(safe_next(parse_qs(parsed.query).get("next", ["/"])[0]))
            return self.send_html(200, login_html(next_path=safe_next(parse_qs(parsed.query).get("next", ["/"])[0])))
        if path == "/register":
            if current_actor(self):
                return self.send_redirect("/")
            email = normalize_email(parse_qs(parsed.query).get("email", [""])[0])
            return self.send_html(200, register_html(email=email))
        if path == "/verify":
            email = normalize_email(parse_qs(parsed.query).get("email", [""])[0])
            suffix = f"?email={quote(email)}" if email else ""
            return self.send_redirect(f"/register{suffix}")
        if path == "/admin":
            session = get_admin_session(self)
            if not session:
                return self.send_redirect("/login")
            return self.admin_page(session, base_url=public_base_url(self))
        if path.startswith("/preview/"):
            upload_id = unquote(path[len("/preview/"):]).strip("/")
            return self.owner_preview(upload_id)
        if path.startswith("/d/"):
            token = unquote(path[3:]).strip("/")
            return self.download_page(token)
        if path.startswith("/delete/"):
            token = unquote(path[8:]).strip("/")
            return self.delete_page(token)
        return self.send_html(404, simple_html("Tidak ditemukan", "Halaman atau link tidak ditemukan."))

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/login":
                return self.login_submit()
            if path == "/register":
                return self.register_submit()
            if path == "/verify":
                return self.verify_submit()
            if path == "/logout":
                return self.logout_submit()
            if path == "/admin/cleanup":
                return self.admin_cleanup()
            if path == "/admin/change-password":
                return self.admin_change_password()
            if path.startswith("/my/files/") and path.endswith("/delete"):
                upload_id = unquote(path[len("/my/files/"):-len("/delete")]).strip("/")
                return self.my_delete_file(upload_id)
            if path.startswith("/admin/uploads/") and path.endswith("/expiry"):
                upload_id = unquote(path[len("/admin/uploads/"):-len("/expiry")]).strip("/")
                return self.admin_set_expiry(upload_id)
            if path.startswith("/admin/delete/"):
                upload_id = unquote(path[len("/admin/delete/"):]).strip("/")
                return self.admin_delete(upload_id)
            if path.startswith("/admin/users/"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    return self.admin_user_action(parts[2], parts[3])
            if path == "/api/register/request-otp":
                return self.request_otp_api()
            if path == "/api/uploads/init":
                return self.api_init()
            if path.startswith("/api/uploads/") and path.endswith("/chunks"):
                upload_id = path.split("/")[3]
                return self.api_chunk(upload_id, parsed)
            if path.startswith("/api/uploads/") and path.endswith("/complete"):
                upload_id = path.split("/")[3]
                return self.api_complete(upload_id)
            if path.startswith("/d/") and path.endswith("/preview"):
                token = unquote(path[3:-8]).strip("/")
                return self.preview_file(token)
            if path.startswith("/d/") and path.endswith("/download"):
                token = unquote(path[3:-9]).strip("/")
                return self.download_file(token)
            if path.startswith("/delete/"):
                token = unquote(path[8:]).strip("/")
                return self.delete_submit(token)
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        except Exception:
            traceback.print_exc()
            return self.send_json(500, {"error": "Terjadi kesalahan server."})
        return self.send_json(404, {"error": "Endpoint tidak ditemukan."})

    def login_submit(self):
        form = self.read_form()
        identifier = form.get("username", "").strip()[:254]
        password = form.get("password", "")
        next_path = safe_next(form.get("next", "/"))
        ts = now_ts()
        ip = client_ip(self)
        with LOCK:
            with db_connect() as conn:
                if login_rate_limited(conn, ip, ts):
                    return self.send_html(429, login_html("Terlalu banyak percobaan login. Coba lagi 15 menit lagi.", next_path))
                if identifier.lower() == "admin":
                    if not verify_admin(conn, "admin", password):
                        record_login_fail(conn, ip, ts)
                        return self.send_html(403, login_html("Username atau password salah.", next_path))
                    token, _csrf = create_admin_session(conn, "admin")
                    return self.send_redirect("/admin", {"Set-Cookie": session_cookie_header(self, token)})
                ok, user = verify_user(conn, identifier, password)
                if not ok:
                    record_login_fail(conn, ip, ts)
                    return self.send_html(403, login_html("Email/username atau password salah.", next_path))
                if user["status"] in ("pending", "unverified"):
                    return self.send_html(403, login_html("Email belum terverifikasi. Masukkan kode OTP dari emailmu.", next_path))
                if user["status"] != "active":
                    return self.send_html(403, login_html("Akunmu sedang dinonaktifkan.", next_path))
                token, _csrf = create_user_session(conn, int(user["id"]))
        return self.send_redirect(next_path, {"Set-Cookie": user_cookie_header(self, token)})

    def request_otp_api(self):
        data = self.read_json()
        email = normalize_email(str(data.get("email", "")))
        username = normalize_username(str(data.get("username", "")))
        password = str(data.get("password", ""))
        confirm_password = str(data.get("confirm_password", ""))
        ts = now_ts()
        ip = client_ip(self)
        if not valid_email(email):
            return self.send_json(400, {"error": "Format email tidak valid."})
        if not valid_username(username):
            return self.send_json(400, {"error": "Username harus 3-32 karakter: huruf, angka, titik, underscore, atau strip."})
        if len(password) < 10:
            return self.send_json(400, {"error": "Password minimal 10 karakter."})
        if password != confirm_password:
            return self.send_json(400, {"error": "Konfirmasi password tidak sama."})
        if not smtp_configured():
            return self.send_json(503, {"error": "Layanan email OTP belum dikonfigurasi."})
        with LOCK:
            with db_connect() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS c FROM rate_events WHERE ip=? AND kind='register' AND ts >= ?",
                    (ip, ts - 3600),
                ).fetchone()
                if int(row["c"]) >= 5:
                    return self.send_json(429, {"error": "Terlalu banyak request OTP dari jaringan ini. Coba lagi nanti."})
                existing = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if existing and existing["status"] == "active":
                    return self.send_json(400, {"error": "Email sudah terdaftar. Login saja."})
                by_username = conn.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
                if by_username and by_username["email"] != email:
                    return self.send_json(400, {"error": "Username sudah dipakai."})
                conn.execute("INSERT INTO rate_events(ip, kind, ts, bytes) VALUES (?, 'register', ?, 0)", (ip, ts))
                if existing:
                    salt_hex = secrets.token_hex(16)
                    conn.execute(
                        "UPDATE users SET username=?, password_salt=?, password_hash=?, status='unverified', updated_at=? WHERE id=?",
                        (username, salt_hex, password_hash(password, salt_hex), ts, int(existing["id"])),
                    )
                else:
                    create_user(conn, email, username, password)
                try:
                    create_and_send_otp(conn, email)
                except RuntimeError as exc:
                    return self.send_json(503, {"error": str(exc)})
                except Exception:
                    return self.send_json(503, {"error": "Gagal mengirim kode OTP. Coba lagi nanti."})
        return self.send_json(200, {"ok": True, "message": "Kode OTP sudah dikirim ke emailmu."})

    def register_submit(self):
        form = self.read_form()
        email = normalize_email(form.get("email", ""))
        username = normalize_username(form.get("username", ""))
        password = form.get("password", "")
        confirm_password = form.get("confirm_password", "")
        code = form.get("code", "")
        if not valid_email(email):
            return self.send_html(400, register_html("Format email tidak valid.", email=email, username=username))
        if not valid_username(username):
            return self.send_html(400, register_html("Username harus 3-32 karakter: huruf, angka, titik, underscore, atau strip.", email=email, username=username))
        if len(password) < 10:
            return self.send_html(400, register_html("Password minimal 10 karakter.", email=email, username=username))
        if password != confirm_password:
            return self.send_html(400, register_html("Konfirmasi password tidak sama.", email=email, username=username))
        with LOCK:
            with db_connect() as conn:
                user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if user and user["status"] == "active":
                    return self.send_html(400, register_html("Email sudah terdaftar. Login saja.", email=email, username=username))
                if not user:
                    return self.send_html(400, register_html("Klik tombol Request OTP dulu, lalu masukkan kodenya.", email=email, username=username))
                by_username = conn.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
                if by_username and int(by_username["id"]) != int(user["id"]):
                    return self.send_html(400, register_html("Username sudah dipakai.", email=email, username=username))
                ok, error = verify_otp(conn, email, code)
                if not ok:
                    return self.send_html(403, register_html(error, email=email, username=username))
                salt_hex = secrets.token_hex(16)
                conn.execute(
                    "UPDATE users SET username=?, password_salt=?, password_hash=?, status='active', updated_at=? WHERE id=?",
                    (username, salt_hex, password_hash(password, salt_hex), now_ts(), int(user["id"])),
                )
                token, _csrf = create_user_session(conn, int(user["id"]))
        return self.send_redirect("/", {"Set-Cookie": user_cookie_header(self, token)})

    def verify_submit(self):
        return self.send_redirect("/register")

    def logout_submit(self):
        admin = get_admin_session(self)
        user = None if admin else get_user_session(self)
        session = admin or user
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman lalu coba lagi."))
        with LOCK:
            with db_connect() as conn:
                if admin:
                    conn.execute("DELETE FROM admin_sessions WHERE token_hash=?", (admin["token_hash"],))
                else:
                    conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (user["token_hash"],))
        cookie = clear_cookie_header(self) if admin else clear_user_cookie_header(self)
        return self.send_redirect("/login", {"Set-Cookie": cookie})

    def admin_user_action(self, user_id, action):
        session = get_admin_session(self)
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman admin lalu coba lagi."))
        try:
            uid = int(user_id)
        except ValueError:
            return self.send_redirect("/admin")
        ts = now_ts()
        with LOCK:
            with db_connect() as conn:
                if action in ("approve", "enable"):
                    conn.execute("UPDATE users SET status='active', updated_at=? WHERE id=?", (ts, uid))
                elif action == "disable":
                    conn.execute("UPDATE users SET status='disabled', updated_at=? WHERE id=?", (ts, uid))
                    conn.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))
                elif action == "delete":
                    conn.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))
                    conn.execute("DELETE FROM users WHERE id=?", (uid,))
                elif action == "reset-password":
                    new_password = form.get("new_password", "")
                    if len(new_password) < 10:
                        return self.send_html(400, simple_html("Password terlalu pendek", "Password baru minimal 10 karakter."))
                    salt_hex = secrets.token_hex(16)
                    conn.execute(
                        "UPDATE users SET password_salt=?, password_hash=?, updated_at=? WHERE id=?",
                        (salt_hex, password_hash(new_password, salt_hex), ts, uid),
                    )
                    conn.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))
        return self.send_redirect("/admin")

    def admin_page(self, session, message="", base_url=""):
        cleanup()
        ts = now_ts()
        with db_connect() as conn:
            used = storage_used(conn, ts)
            rows = conn.execute("SELECT * FROM uploads ORDER BY created_at DESC LIMIT 100").fetchall()
            ready_count = conn.execute("SELECT COUNT(*) AS c FROM uploads WHERE status='ready'").fetchone()["c"]
            uploading_count = conn.execute("SELECT COUNT(*) AS c FROM uploads WHERE status='uploading'").fetchone()["c"]
            users = conn.execute("SELECT * FROM users ORDER BY created_at DESC LIMIT 100").fetchall()
        csrf = html.escape(session["csrf_token"])
        msg_html = f'<p class="notice">{html.escape(message)}</p>' if message else ""
        rows_html = []
        for row in rows:
            created = format_wib(row["created_at"])
            expires = upload_expiry_label(row)
            downloads = f"{int(row['download_count'])}/{'∞' if int(row['max_downloads']) == 0 else int(row['max_downloads'])}"
            progress = ""
            if row["status"] == "uploading":
                progress = f"<br><span class=\"small\">{format_bytes(row['received'])} / {format_bytes(row['size'])}</span>"
            copy_button = ""
            file_actions = ""
            if row["status"] == "ready":
                copy_button = f'<button class="copy-btn" type="button" data-copy-link="/d/{quote(row["token"])}" aria-label="Salin link download" title="Salin link download"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button>'
                file_actions = f'<div class="file-actions"><a href="/d/{quote(row["token"])}">Download</a> {copy_button}</div>'
            share = f'<a class="share-url" href="/d/{quote(row["token"])}">{html.escape(share_url(base_url, row["token"]))}</a> {copy_button}' if row["status"] == "ready" else "-"
            owner = row["owner_email"] or "-"
            access = "login" if int(row["login_required"] or 0) else "publik"
            if row["status"] == "ready":
                expiry_action = f"""
                    <form method="post" action="/admin/uploads/{quote(row['upload_id'])}/expiry" class="expiry-form">
                      <input type="hidden" name="csrf" value="{csrf}">
                      <select name="duration" aria-label="Durasi file">
                        <option value="1">1 jam</option>
                        <option value="24">24 jam</option>
                        <option value="72">3 hari</option>
                        <option value="168">7 hari</option>
                        <option value="permanent">Permanen</option>
                      </select>
                      <button class="inline-btn" type="submit">Ubah</button>
                    </form>
                    <form method="post" action="/admin/delete/{quote(row['upload_id'])}" class="inline-form">
                      <input type="hidden" name="csrf" value="{csrf}">
                      <button class="danger inline-btn" type="submit">Hapus</button>
                    </form>
                """
            elif row["status"] == "uploading":
                expiry_action = f"""
                    <form method="post" action="/admin/delete/{quote(row['upload_id'])}" class="inline-form">
                      <input type="hidden" name="csrf" value="{csrf}">
                      <button class="danger inline-btn" type="submit">Hapus</button>
                    </form>
                """
            else:
                expiry_action = '<span class="small">history</span>'
            rows_html.append(
                f"""
                <tr>
                  <td data-label="Nama">{html.escape(row['filename'])}{progress}{file_actions}</td>
                  <td data-label="Owner">{html.escape(owner)}<br><span class="small">{access}</span></td>
                  <td data-label="Ukuran">{format_bytes(row['size'])}</td>
                  <td data-label="Status">{html.escape(upload_status_label(row))}</td>
                  <td data-label="Download">{downloads}</td>
                  <td data-label="Dibuat / kedaluwarsa">{html.escape(created)}<br><span class="small">exp {html.escape(expires)}</span></td>
                  <td data-label="Link">{share}</td>
                  <td data-label="Aksi">{expiry_action}</td>
                </tr>
                """
            )
        if not rows_html:
            rows_html.append('<tr><td colspan="8" class="muted">Belum ada file.</td></tr>')
        users_html = []
        for user in users:
            created = format_wib(user["created_at"])
            last_login = "-"
            if user["last_login_at"]:
                last_login = format_wib(user["last_login_at"])
            if user["status"] in ("pending", "unverified"):
                action_html = '<span class="small">menunggu OTP</span>'
            elif user["status"] == "active":
                action_html = f'<form method="post" action="/admin/users/{int(user["id"])}/disable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="inline-btn secondary" type="submit">Disable</button></form>'
            else:
                action_html = f'<form method="post" action="/admin/users/{int(user["id"])}/enable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="inline-btn" type="submit">Enable</button></form>'
            action_html += f' <form method="post" action="/admin/users/{int(user["id"])}/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="danger inline-btn" type="submit">Hapus</button></form>'
            action_html += f'<form method="post" action="/admin/users/{int(user["id"])}/reset-password" class="reset-form"><input type="hidden" name="csrf" value="{csrf}"><input type="password" name="new_password" placeholder="Password baru" minlength="10" required><button class="inline-btn" type="submit">Reset password</button></form>'
            username_label = user["username"] or "-"
            users_html.append(
                f"<tr><td data-label=\"User\">{html.escape(username_label)}<br><span class=\"small\">{html.escape(user['email'])}</span></td><td data-label=\"Status\">{html.escape(user['status'])}</td><td data-label=\"Password\"><span class=\"small\">tersimpan hash, tidak bisa dilihat</span></td><td data-label=\"Waktu daftar\">{html.escape(created)}</td><td data-label=\"Login terakhir\">{html.escape(last_login)}</td><td data-label=\"Aksi\">{action_html}</td></tr>"
            )
        if not users_html:
            users_html.append('<tr><td colspan="6" class="muted">Belum ada user terdaftar.</td></tr>')
        body = f"""
        <main class="card wide">
          <p class="eyebrow">TempShare Admin</p>
          <h1>Admin panel</h1>
          {msg_html}
          <p class="muted">Storage terpakai {format_bytes(used)} dari {format_bytes(MAX_STORAGE_BYTES)} · file siap download: {ready_count} · upload berjalan: {uploading_count}</p>
          <div class="actions">
            <form method="post" action="/admin/cleanup" class="inline-form">
              <input type="hidden" name="csrf" value="{csrf}">
              <button class="inline-btn" type="submit">Bersihkan kedaluwarsa</button>
            </form>
            <form method="post" action="/logout" class="inline-form">
              <input type="hidden" name="csrf" value="{csrf}">
              <button class="inline-btn secondary" type="submit">Logout</button>
            </form>
          </div>
          <h2>User terdaftar</h2>
          <div class="table-wrap">
            <table>
              <thead><tr><th>User</th><th>Status</th><th>Password</th><th>Waktu daftar</th><th>Login terakhir</th><th>Aksi</th></tr></thead>
              <tbody>{''.join(users_html)}</tbody>
            </table>
          </div>
          <h2>File</h2>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Nama</th><th>Owner / akses</th><th>Ukuran</th><th>Status</th><th>Download</th><th>Dibuat / kedaluwarsa</th><th>Link</th><th>Aksi</th></tr></thead>
              <tbody>{''.join(rows_html)}</tbody>
            </table>
          </div>
          <h2>Ganti password admin</h2>
          <form method="post" action="/admin/change-password">
            <input type="hidden" name="csrf" value="{csrf}">
            <label>Password sekarang<input type="password" name="current_password" autocomplete="current-password" required></label>
            <label>Password baru<input type="password" name="new_password" autocomplete="new-password" minlength="10" required></label>
            <button type="submit">Ganti password</button>
          </form>
        </main>
        <script>
          async function copyLink(btn) {{
            const url = location.origin + btn.dataset.copyLink;
            try {{ await navigator.clipboard.writeText(url); }} catch (err) {{
              const ta = document.createElement('textarea');
              ta.value = url; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
            }}
            btn.classList.add('copied');
            btn.title = 'Link tersalin';
            setTimeout(() => {{ btn.classList.remove('copied'); btn.title = 'Salin link download'; }}, 1500);
          }}
          document.addEventListener('click', (event) => {{
            const btn = event.target.closest('[data-copy-link]');
            if (btn) copyLink(btn);
          }});
        </script>
        """
        return self.send_html(200, page_html("Admin panel", body))

    def my_delete_file(self, upload_id):
        actor = current_actor(self)
        if not actor:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(actor["session"], form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman lalu coba lagi."))
        owners = {v for v in (actor.get("email"), actor.get("username"), actor.get("label")) if v}
        with LOCK:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
                if row and row["owner_email"] in owners and row["status"] in ("ready", "uploading"):
                    mark_upload_gone(conn, row, "deleted", "user_delete")
        return self.send_redirect("/")

    def admin_set_expiry(self, upload_id):
        session = get_admin_session(self)
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman admin lalu coba lagi."))
        duration = form.get("duration", "")
        ts = now_ts()
        with LOCK:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
                if not row or row["status"] != "ready" or not row["storage_name"]:
                    return self.send_html(410, simple_html("File tidak aktif", "Durasi hanya bisa diubah untuk file yang masih aktif."))
                if duration == "permanent":
                    conn.execute("UPDATE uploads SET permanent=1, updated_at=? WHERE upload_id=?", (ts, upload_id))
                else:
                    try:
                        hours = int(duration)
                    except ValueError:
                        return self.send_html(400, simple_html("Durasi tidak valid", "Pilih durasi yang tersedia."))
                    if hours not in (1, 24, 72, 168):
                        return self.send_html(400, simple_html("Durasi tidak valid", "Pilih durasi yang tersedia."))
                    conn.execute(
                        "UPDATE uploads SET permanent=0, expires_at=?, updated_at=? WHERE upload_id=?",
                        (ts + hours * 3600, ts, upload_id),
                    )
        return self.send_redirect("/admin")

    def admin_delete(self, upload_id):
        session = get_admin_session(self)
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman admin lalu coba lagi."))
        with LOCK:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
                if row and row["status"] in ("ready", "uploading"):
                    mark_upload_gone(conn, row, "deleted", "admin_delete")
        return self.send_redirect("/admin")

    def admin_cleanup(self):
        session = get_admin_session(self)
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman admin lalu coba lagi."))
        cleanup()
        return self.send_redirect("/admin")

    def admin_change_password(self):
        session = get_admin_session(self)
        if not session:
            return self.send_redirect("/login")
        form = self.read_form()
        if not csrf_ok(session, form):
            return self.send_html(403, simple_html("Sesi tidak valid", "Token keamanan tidak cocok. Muat ulang halaman admin lalu coba lagi."))
        current = form.get("current_password", "")
        new_password = form.get("new_password", "")
        if len(new_password) < 10:
            return self.admin_page(session, "Password baru minimal 10 karakter.")
        with LOCK:
            with db_connect() as conn:
                if not verify_admin(conn, session["username"], current):
                    return self.admin_page(session, "Password sekarang salah.")
                create_admin_user(conn, session["username"], new_password)
                conn.execute(
                    "DELETE FROM admin_sessions WHERE username=? AND token_hash<>?",
                    (session["username"], session["token_hash"]),
                )
        return self.admin_page(session, "Password admin berhasil diganti.")

    def api_init(self):
        cleanup()
        data = self.read_json()
        filename = clean_filename(str(data.get("filename", "file")))
        try:
            size = int(data.get("size", 0))
            expiry_hours = int(data.get("expiry_hours", 24))
            max_downloads = int(data.get("max_downloads", 0))
        except (TypeError, ValueError):
            return self.send_json(400, {"error": "Data upload tidak valid."})
        password = str(data.get("password", "") or "")
        actor = current_actor(self)
        if not actor:
            return self.send_json(401, {"error": "Login dulu untuk upload."})
        public_link = bool(data.get("public_link"))
        login_required = 0 if public_link else 1
        owner_email = actor.get("email") or actor["label"]
        if size <= 0:
            return self.send_json(400, {"error": "File kosong tidak bisa diupload."})
        if size > MAX_FILE_BYTES:
            return self.send_json(413, {"error": f"File terlalu besar. Maksimal {format_bytes(MAX_FILE_BYTES)}."})
        if expiry_hours not in (1, 24, 72, 168):
            expiry_hours = 24
        if max_downloads not in (0, 1, 5, 10, 25, 100):
            max_downloads = 0
        if len(password) > 128:
            return self.send_json(400, {"error": "Password terlalu panjang."})
        ts = now_ts()
        ip = client_ip(self)
        upload_id = secrets.token_urlsafe(24)
        token = secrets.token_urlsafe(24)
        delete_token = secrets.token_urlsafe(32)
        salt_hex = None
        pw_hash = None
        if password:
            salt_hex = secrets.token_hex(16)
            pw_hash = password_hash(password, salt_hex)
        with LOCK:
            with db_connect() as conn:
                rate_error = check_rate_limit(conn, ip, size, ts)
                if rate_error:
                    return self.send_json(429, {"error": rate_error})
                if storage_used(conn, ts) + size > MAX_STORAGE_BYTES:
                    return self.send_json(507, {"error": "Storage TempShare sedang penuh. Coba lagi nanti."})
                conn.execute(
                    """
                    INSERT INTO uploads (
                        upload_id, token, filename, size, received, storage_name, status,
                        created_at, updated_at, expires_at, password_salt, password_hash,
                        max_downloads, download_count, delete_token_hash, client_ip, owner_email, login_required
                    ) VALUES (?, ?, ?, ?, 0, NULL, 'uploading', ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                    """,
                    (
                        upload_id,
                        token,
                        filename,
                        size,
                        ts,
                        ts,
                        ts + expiry_hours * 3600,
                        salt_hex,
                        pw_hash,
                        max_downloads,
                        sha256_hex(delete_token),
                        ip,
                        owner_email,
                        login_required,
                    ),
                )
                conn.execute("INSERT INTO rate_events(ip, kind, ts, bytes) VALUES (?, 'init', ?, ?)", (ip, ts, size))
        (TMP_DIR / f"{upload_id}.part").touch(exist_ok=True)
        return self.send_json(200, {"upload_id": upload_id, "chunk_bytes": CHUNK_BYTES, "delete_token": delete_token})

    def api_chunk(self, upload_id, parsed):
        query = parse_qs(parsed.query)
        try:
            offset = int(query.get("offset", ["0"])[0])
        except ValueError:
            return self.send_json(400, {"error": "Offset tidak valid."})
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > CHUNK_BYTES:
            return self.send_json(400, {"error": "Ukuran chunk tidak valid."})
        body = self.rfile.read(length)
        ts = now_ts()
        with LOCK:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
                if not row or row["status"] != "uploading":
                    return self.send_json(404, {"error": "Sesi upload tidak ditemukan."})
                if row["expires_at"] <= ts:
                    mark_upload_gone(conn, row, "expired", "expired", ts)
                    return self.send_json(410, {"error": "Sesi upload kedaluwarsa."})
                if offset != int(row["received"]):
                    return self.send_json(409, {"error": "Offset chunk tidak cocok.", "received": int(row["received"])})
                if offset + length > int(row["size"]):
                    return self.send_json(400, {"error": "Chunk melebihi ukuran file."})
                part_path = TMP_DIR / f"{upload_id}.part"
                with open(part_path, "ab") as fh:
                    fh.write(body)
                received = offset + length
                conn.execute("UPDATE uploads SET received=?, updated_at=? WHERE upload_id=?", (received, ts, upload_id))
        return self.send_json(200, {"received": received})

    def api_complete(self, upload_id):
        ts = now_ts()
        with LOCK:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
                if not row:
                    return self.send_json(404, {"error": "Sesi upload tidak ditemukan."})
                if row["status"] == "ready":
                    return self.send_json(200, {"share_path": f"/d/{row['token']}", "expires_at": int(row["expires_at"]), "login_required": int(row["login_required"] or 0)})
                if row["status"] != "uploading" or int(row["received"]) != int(row["size"]):
                    return self.send_json(400, {"error": "Upload belum lengkap."})
                storage_name = f"{row['token']}.bin"
                part_path = TMP_DIR / f"{upload_id}.part"
                final_path = FILES_DIR / storage_name
                if not part_path.exists() or part_path.stat().st_size != int(row["size"]):
                    return self.send_json(400, {"error": "File upload tidak lengkap."})
                part_path.replace(final_path)
                conn.execute(
                    "UPDATE uploads SET status='ready', storage_name=?, updated_at=? WHERE upload_id=?",
                    (storage_name, ts, upload_id),
                )
                token = row["token"]
                expires_at = int(row["expires_at"])
                login_required = int(row["login_required"] or 0)
        return self.send_json(200, {"share_path": f"/d/{token}", "expires_at": expires_at, "login_required": login_required})

    def get_ready_upload(self, token):
        cleanup()
        with db_connect() as conn:
            row = conn.execute("SELECT * FROM uploads WHERE token=?", (token,)).fetchone()
        if not row or row["status"] != "ready":
            return None
        if not int(row["permanent"] or 0) and int(row["expires_at"]) <= now_ts():
            return None
        if int(row["max_downloads"]) > 0 and int(row["download_count"]) >= int(row["max_downloads"]):
            return None
        return row

    def download_page(self, token):
        row = self.get_ready_upload(token)
        if not row:
            return self.send_html(410, simple_html("Link tidak tersedia", "Link sudah kedaluwarsa, mencapai batas download, atau file sudah dihapus."))
        if int(row["login_required"] or 0) and not current_actor(self):
            return self.send_html(401, login_required_html(token))
        remaining = "tanpa batas" if int(row["max_downloads"]) == 0 else str(max(0, int(row["max_downloads"]) - int(row["download_count"])))
        expires = upload_expiry_label(row)
        password_field = ""
        if row["password_hash"]:
            password_field = '<label>Password<input type="password" name="password" autocomplete="current-password" required></label>'
        preview_button = ""
        if preview_mime(row["filename"]):
            preview_button = f'<button class="secondary" type="submit" formaction="/d/{quote(token)}/preview" formtarget="_blank">Preview file</button>'
        body = f"""
        <main class="card">
          <p class="eyebrow">TempShare</p>
          <h1>{html.escape(row['filename'])}</h1>
          <p class="muted">{format_bytes(row['size'])} · kedaluwarsa {html.escape(expires)} · sisa download: {html.escape(remaining)}</p>
          <form method="post" action="/d/{quote(token)}/download">
            {password_field}
            <button type="submit">Download file</button>
            {preview_button}
          </form>
          <p class="small">Preview tersedia untuk gambar, teks, PDF, audio, dan video tertentu. Jangan buka file dari sumber yang tidak kamu percaya.</p>
        </main>
        """
        return self.send_html(200, page_html("Download file", body))

    def serve_preview(self, row):
        mime = preview_mime(row["filename"])
        if not mime:
            return self.send_html(415, simple_html("Preview tidak tersedia", "Tipe file ini tidak bisa dipreview di browser. Gunakan tombol download."))
        file_path = FILES_DIR / row["storage_name"]
        if not file_path.exists():
            return self.send_html(410, simple_html("File tidak tersedia", "File sudah tidak ada di server."))
        size = file_path.stat().st_size
        start = 0
        end = size - 1
        status = 200
        range_header = self.headers.get("Range", "")
        if range_header.startswith("bytes="):
            range_value = range_header[6:].split(",", 1)[0].strip()
            start_text, _, end_text = range_value.partition("-")
            try:
                if start_text:
                    start = int(start_text)
                    end = int(end_text) if end_text else size - 1
                elif end_text:
                    suffix = int(end_text)
                    start = max(0, size - suffix)
                    end = size - 1
                else:
                    raise ValueError
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_security_headers()
                self.end_headers()
                return
            if start < 0 or end < start or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_security_headers()
                self.end_headers()
                return
            end = min(end, size - 1)
            status = 206
        length = end - start + 1 if size else 0
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Disposition", f"inline; filename*=UTF-8''{quote(row['filename'])}")
        self.send_security_headers()
        self.end_headers()
        try:
            with open(file_path, "rb") as fh:
                fh.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = fh.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def preview_file(self, token):
        form = self.read_form()
        row = self.get_ready_upload(token)
        if not row:
            return self.send_html(410, simple_html("Link tidak tersedia", "Link sudah kedaluwarsa, mencapai batas download, atau file sudah dihapus."))
        if int(row["login_required"] or 0) and not current_actor(self):
            return self.send_html(401, login_required_html(token))
        if row["password_hash"]:
            supplied = form.get("password", "")
            actual = password_hash(supplied, row["password_salt"]) if supplied else ""
            if not hmac.compare_digest(actual, row["password_hash"]):
                return self.send_html(403, simple_html("Password salah", "Password untuk file ini tidak cocok."))
        return self.serve_preview(row)

    def owner_preview(self, upload_id):
        actor = current_actor(self)
        if not actor:
            return self.send_redirect("/login")
        cleanup()
        with db_connect() as conn:
            row = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
        if not row or row["status"] != "ready":
            return self.send_html(410, simple_html("File tidak tersedia", "File sudah kedaluwarsa, mencapai batas download, atau sudah dihapus."))
        if not int(row["permanent"] or 0) and int(row["expires_at"]) <= now_ts():
            return self.send_html(410, simple_html("File tidak tersedia", "File sudah kedaluwarsa."))
        if int(row["max_downloads"]) > 0 and int(row["download_count"]) >= int(row["max_downloads"]):
            return self.send_html(410, simple_html("File tidak tersedia", "File sudah mencapai batas download."))
        owners = {v for v in (actor.get("email"), actor.get("username"), actor.get("label")) if v}
        if actor["kind"] != "admin" and row["owner_email"] not in owners:
            return self.send_html(403, simple_html("Tidak punya akses", "Kamu hanya bisa preview file milikmu sendiri."))
        return self.serve_preview(row)

    def download_file(self, token):
        form = self.read_form()
        row = self.get_ready_upload(token)
        if not row:
            return self.send_html(410, simple_html("Link tidak tersedia", "Link sudah kedaluwarsa, mencapai batas download, atau file sudah dihapus."))
        if int(row["login_required"] or 0) and not current_actor(self):
            return self.send_html(401, login_required_html(token))
        if row["password_hash"]:
            supplied = form.get("password", "")
            expected = row["password_hash"]
            actual = password_hash(supplied, row["password_salt"]) if supplied else ""
            if not hmac.compare_digest(actual, expected):
                return self.send_html(403, simple_html("Password salah", "Password untuk file ini tidak cocok."))
        ts = now_ts()
        with LOCK:
            with db_connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE uploads SET download_count=download_count+1, updated_at=?
                    WHERE token=? AND status='ready' AND (permanent=1 OR expires_at>?)
                      AND (max_downloads=0 OR download_count<max_downloads)
                    """,
                    (ts, token, ts),
                )
                if cur.rowcount != 1:
                    return self.send_html(410, simple_html("Link tidak tersedia", "Link sudah kedaluwarsa atau mencapai batas download."))
                updated = conn.execute("SELECT * FROM uploads WHERE token=?", (token,)).fetchone()
        file_path = FILES_DIR / updated["storage_name"]
        if not file_path.exists():
            return self.send_html(410, simple_html("File tidak tersedia", "File sudah tidak ada di server."))
        filename = updated["filename"]
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(file_path.stat().st_size))
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}")
        self.send_security_headers()
        self.end_headers()
        try:
            with open(file_path, "rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            if int(updated["max_downloads"]) > 0 and int(updated["download_count"]) >= int(updated["max_downloads"]):
                with LOCK:
                    with db_connect() as conn:
                        row2 = conn.execute("SELECT * FROM uploads WHERE token=?", (token,)).fetchone()
                        if row2:
                            mark_upload_gone(conn, row2, "maxed", "max_downloads")

    def find_by_delete_token(self, token):
        digest = sha256_hex(token)
        with db_connect() as conn:
            rows = conn.execute("SELECT * FROM uploads").fetchall()
        for row in rows:
            if hmac.compare_digest(digest, row["delete_token_hash"]):
                return row
        return None

    def delete_page(self, token):
        row = self.find_by_delete_token(token)
        if not row:
            return self.send_html(404, simple_html("Link hapus tidak valid", "File mungkin sudah dihapus atau link hapus salah."))
        if row["status"] not in ("ready", "uploading"):
            return self.send_html(410, simple_html("File sudah tidak aktif", "File ini sudah kedaluwarsa, mencapai batas download, atau sudah dihapus."))
        body = f"""
        <main class="card">
          <p class="eyebrow">TempShare</p>
          <h1>Hapus file ini?</h1>
          <p class="muted">{html.escape(row['filename'])} · {format_bytes(row['size'])}</p>
          <form method="post" action="/delete/{quote(token)}">
            <button class="danger" type="submit">Ya, hapus sekarang</button>
          </form>
        </main>
        """
        return self.send_html(200, page_html("Hapus file", body))

    def delete_submit(self, token):
        row = self.find_by_delete_token(token)
        if not row:
            return self.send_html(404, simple_html("Link hapus tidak valid", "File mungkin sudah dihapus atau link hapus salah."))
        with LOCK:
            with db_connect() as conn:
                fresh = conn.execute("SELECT * FROM uploads WHERE upload_id=?", (row["upload_id"],)).fetchone()
                if fresh and fresh["status"] in ("ready", "uploading"):
                    mark_upload_gone(conn, fresh, "deleted", "user_delete")
        return self.send_html(200, simple_html("File dihapus", "File dan link downloadnya sudah dihapus dari TempShare."))


def page_html(title, body):
    return f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{html.escape(title)} · TempShare</title>
<style>
:root {{ color-scheme: light dark; --bg:#f6f7f9; --card:#fff; --text:#17202a; --muted:#667085; --line:#d9dee7; --accent:#2563eb; --danger:#dc2626; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#0f1115; --card:#171b22; --text:#eef2f7; --muted:#a7b0bf; --line:#2a303b; --accent:#60a5fa; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif; background:var(--bg); color:var(--text); }}
.wrap {{ min-height:100vh; display:flex; align-items:center; justify-content:center; padding:clamp(14px,4vw,28px); }}
.card {{ width:min(680px,100%); background:var(--card); border:1px solid var(--line); border-radius:18px; padding:clamp(22px,4vw,32px); box-shadow:0 18px 50px rgba(0,0,0,.08); }}
.card.narrow {{ width:min(560px,100%); }}
.card.wide {{ width:min(980px,100%); }}
h2 {{ margin:26px 0 10px; font-size:20px; }}
.notice {{ border:1px solid var(--line); border-radius:12px; padding:12px 14px; background:rgba(37,99,235,.08); }}
.danger-text {{ color:var(--danger); }}
.success-text {{ color:#86efac; }}
.actions {{ display:flex; gap:10px; flex-wrap:wrap; margin:18px 0; }}
.inline-form {{ display:inline; }}
.inline-btn {{ width:auto; padding:10px 14px; }}
.secondary {{ background:transparent; color:var(--text); border:1px solid var(--line); }}
.table-wrap {{ overflow-x:auto; border:1px solid var(--line); border-radius:14px; }}
table {{ width:100%; border-collapse:collapse; min-width:760px; }}
th, td {{ padding:11px 12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; overflow-wrap:anywhere; }}
th {{ font-size:13px; color:var(--muted); }}
.eyebrow {{ margin:0 0 8px; color:var(--accent); font-weight:700; letter-spacing:.08em; text-transform:uppercase; font-size:12px; }}
h1 {{ margin:0 0 10px; font-size:30px; line-height:1.15; overflow-wrap:anywhere; }}
p {{ line-height:1.55; }}
.muted {{ color:var(--muted); }}
.small {{ color:var(--muted); font-size:13px; }}
form {{ display:grid; gap:14px; margin-top:18px; }}
label {{ display:block; margin:0; font-weight:650; }}
input, select {{ width:100%; min-height:48px; margin-top:7px; padding:12px 13px; border:1px solid var(--line); border-radius:12px; background:transparent; color:var(--text); font:inherit; font-size:16px; }}
input:focus, select:focus {{ outline:2px solid rgba(37,99,235,.28); border-color:var(--accent); }}
button {{ width:100%; min-height:48px; border:0; border-radius:12px; padding:13px 16px; background:var(--accent); color:white; font:inherit; font-weight:750; cursor:pointer; }}
button:hover {{ filter:brightness(1.05); }}
.button-link {{ display:block; text-align:center; text-decoration:none; border-radius:12px; padding:13px 16px; background:var(--accent); color:white; font-weight:750; }}
.secondary-link {{ background:transparent; color:var(--text); border:1px solid var(--line); }}
.checkbox {{ display:flex; gap:10px; align-items:flex-start; font-weight:650; }}
.checkbox input {{ width:auto; margin-top:4px; }}
.otp-row {{ display:grid; grid-template-columns:minmax(0,1fr) auto; gap:10px; align-items:stretch; margin-top:7px; }}
.otp-row input {{ margin-top:0; letter-spacing:.18em; text-align:center; }}
.otp-row button {{ width:auto; min-width:118px; padding:0 18px; }}
.field-help {{ display:block; margin-top:6px; color:var(--muted); font-size:13px; font-weight:500; }}
input.is-valid {{ border-color:#22c55e !important; box-shadow:0 0 0 3px rgba(34,197,94,.18); }}
input.is-invalid {{ border-color:var(--danger) !important; box-shadow:0 0 0 3px rgba(248,113,113,.18); }}
.password-status {{ min-height:20px; }}
.password-status.valid {{ color:#86efac; }}
.password-status.invalid {{ color:var(--danger); }}
.file-actions {{ margin-top:6px; font-size:13px; font-weight:700; }}
.copy-btn {{ width:32px; height:32px; min-height:32px; padding:6px; margin-left:6px; vertical-align:middle; display:inline-flex; align-items:center; justify-content:center; }}
.copy-btn svg {{ width:16px; height:16px; fill:none; stroke:currentColor; stroke-width:2; stroke-linecap:round; stroke-linejoin:round; }}
.copy-btn.copied {{ background:#14532d; }}
.share-url {{ word-break:break-all; font-size:13px; }}
.reset-form {{ display:flex; gap:6px; margin-top:8px; }}
.reset-form input {{ min-width:130px; }}
.reset-form button {{ width:auto; white-space:nowrap; }}
.expiry-form {{ display:flex; gap:6px; margin-bottom:8px; }}
.expiry-form select {{ min-height:40px; margin-top:0; padding:8px 10px; }}
.expiry-form button {{ width:auto; white-space:nowrap; }}
button:disabled {{ opacity:.55; cursor:not-allowed; }}
.danger {{ background:var(--danger); }}
.drop {{ border:2px dashed var(--line); border-radius:16px; padding:28px; text-align:center; margin:18px 0; }}
.drop.drag {{ border-color:var(--accent); }}
.grid {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }}
@media (max-width:760px) {{
  .table-wrap {{ overflow:visible; border:0; border-radius:0; }}
  table {{ min-width:0; }}
  table, thead, tbody, tr, td {{ display:block; width:100%; }}
  thead {{ display:none; }}
  tr {{ border:1px solid var(--line); border-radius:14px; padding:12px; margin-bottom:12px; background:rgba(127,127,127,.05); }}
  td {{ border:0; padding:7px 0; }}
  td::before {{ content:attr(data-label); display:block; color:var(--muted); font-size:12px; font-weight:700; margin-bottom:2px; }}
  td[colspan]::before {{ content:none; }}
  .expiry-form {{ flex-wrap:wrap; }}
  .expiry-form select {{ flex:1 1 160px; }}
}}
@media (max-width:560px) {{ .grid {{ grid-template-columns:1fr; }} .card {{ padding:20px; border-radius:16px; }} h1 {{ font-size:26px; }} .otp-row {{ grid-template-columns:1fr; }} .otp-row button {{ width:100%; padding:13px 16px; }} .reset-form {{ flex-direction:column; }} .reset-form button {{ width:100%; }} }}
progress {{ width:100%; height:14px; margin:14px 0 6px; }}
.result {{ display:none; margin-top:18px; padding:16px; border:1px solid var(--line); border-radius:14px; overflow-wrap:anywhere; }}
a {{ color:var(--accent); }}
</style>
</head>
<body><div class="wrap">{body}</div></body>
</html>"""


def login_html(error="", next_path="/"):
    error_html = f'<p class="notice danger-text">{html.escape(error)}</p>' if error else ""
    body = f"""
    <main class="card">
      <p class="eyebrow">TempShare</p>
      <h1>Login</h1>
      <p class="muted">Masuk dengan email atau username terdaftar untuk upload file. Admin memakai username <strong>admin</strong>.</p>
      {error_html}
      <form method="post" action="/login">
        <input type="hidden" name="next" value="{html.escape(safe_next(next_path))}">
        <label>Email atau username<input name="username" autocomplete="username" required></label>
        <label>Password<input type="password" name="password" autocomplete="current-password" required></label>
        <button type="submit">Login</button>
      </form>
      <p class="small">Belum punya akun? <a href="/register">Daftar dengan email</a></p>
      <p class="small"><a href="/">Kembali ke TempShare</a></p>
    </main>
    """
    return page_html("Login", body)


def register_html(error="", success="", email="", username=""):
    error_html = f'<p class="notice danger-text">{html.escape(error)}</p>' if error else ""
    success_html = f'<p class="notice">{html.escape(success)}</p>' if success else ""
    body = f"""
    <main class="card narrow">
      <p class="eyebrow">TempShare</p>
      <h1>Daftar user</h1>
      <p class="muted">Isi email, username, dan password, klik Request OTP, masukkan kodenya, lalu klik Daftar.</p>
      {error_html}
      {success_html}
      <form method="post" action="/register" id="registerForm">
        <label>Email<input id="email" type="email" name="email" autocomplete="email" value="{html.escape(email)}" required></label>
        <label>Username<input id="username" name="username" autocomplete="username" value="{html.escape(username)}" minlength="3" maxlength="32" required></label>
        <label>Password<input id="password" type="password" name="password" autocomplete="new-password" minlength="10" required><span class="field-help">Minimal 10 karakter.</span></label>
        <label>Konfirmasi password<input id="confirmPassword" type="password" name="confirm_password" autocomplete="new-password" minlength="10" required><span id="passwordStatus" class="field-help" role="status"></span></label>
        <label>OTP
          <span class="otp-row">
            <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required>
            <button id="requestOtp" type="button">Request</button>
          </span>
        </label>
        <p id="otpStatus" class="small" role="status"></p>
        <button id="registerBtn" type="submit">Daftar</button>
      </form>
      <p class="small">Sudah punya akun? <a href="/login">Login</a></p>
    </main>
    <script>
      const requestBtn = document.getElementById('requestOtp');
      const statusEl = document.getElementById('otpStatus');
      const registerForm = document.getElementById('registerForm');
      const passwordInput = document.getElementById('password');
      const confirmInput = document.getElementById('confirmPassword');
      const passwordStatus = document.getElementById('passwordStatus');
      const registerBtn = document.getElementById('registerBtn');
      let otpCooldown = false;
      function checkPasswords() {{
        const password = passwordInput.value;
        const confirmPassword = confirmInput.value;
        let message = '';
        let ok = false;
        let state = 'idle';
        if (!password && !confirmPassword) {{
          message = '';
        }} else if (password.length < 10) {{
          message = '✕ Password minimal 10 karakter.';
          state = 'invalid';
        }} else if (!confirmPassword) {{
          message = 'Ketik ulang password untuk konfirmasi.';
          state = 'idle';
        }} else if (password !== confirmPassword) {{
          message = '✕ Konfirmasi password masih berbeda.';
          state = 'invalid';
        }} else {{
          message = '✓ Konfirmasi password cocok.';
          ok = true;
          state = 'valid';
        }}
        passwordStatus.textContent = message;
        passwordStatus.className = `field-help password-status ${{state}}`;
        passwordInput.classList.toggle('is-invalid', Boolean(password) && password.length < 10);
        passwordInput.classList.toggle('is-valid', ok);
        confirmInput.classList.toggle('is-invalid', state === 'invalid' && Boolean(confirmPassword));
        confirmInput.classList.toggle('is-valid', ok);
        confirmInput.setCustomValidity(ok || !confirmPassword ? '' : 'Konfirmasi password tidak sama.');
        registerBtn.disabled = !ok;
        requestBtn.disabled = !ok || otpCooldown;
        return ok;
      }}
      passwordInput.addEventListener('input', checkPasswords);
      confirmInput.addEventListener('input', checkPasswords);
      registerForm.addEventListener('submit', (event) => {{
        if (!checkPasswords()) {{
          event.preventDefault();
          confirmInput.focus();
        }}
      }});
      checkPasswords();
      requestBtn.addEventListener('click', async () => {{
        const email = document.getElementById('email').value.trim();
        const username = document.getElementById('username').value.trim();
        const password = document.getElementById('password').value;
        const confirmPassword = document.getElementById('confirmPassword').value;
        if (!email || !username || password.length < 10) {{
          statusEl.textContent = 'Isi Email, Username, dan Password minimal 10 karakter dulu.';
          return;
        }}
        if (!checkPasswords()) {{
          statusEl.textContent = 'Perbaiki password dan konfirmasi password dulu.';
          document.getElementById('confirmPassword').focus();
          return;
        }}
        otpCooldown = true;
        requestBtn.disabled = true;
        statusEl.textContent = 'Mengirim OTP...';
        try {{
          const res = await fetch('/api/register/request-otp', {{
            method: 'POST',
            headers: {{'Content-Type': 'application/json'}},
            body: JSON.stringify({{email, username, password, confirm_password: confirmPassword}})
          }});
          const data = await res.json().catch(() => ({{}}));
          if (!res.ok) throw new Error(data.error || 'Gagal mengirim OTP.');
          statusEl.textContent = data.message || 'Kode OTP sudah dikirim ke emailmu.';
          document.getElementById('code').focus();
          let wait = 60;
          requestBtn.textContent = `Request (${{wait}})`;
          const timer = setInterval(() => {{
            wait -= 1;
            if (wait <= 0) {{ clearInterval(timer); otpCooldown = false; requestBtn.textContent = 'Request'; checkPasswords(); }}
            else requestBtn.textContent = `Request (${{wait}})`;
          }}, 1000);
        }} catch (err) {{
          statusEl.textContent = err.message;
          otpCooldown = false;
          checkPasswords();
        }}
      }});
    </script>
    """
    return page_html("Daftar user", body)


def landing_html():
    body = f"""
    <main class="card">
      <p class="eyebrow">TempShare</p>
      <h1>Kirim file sementara untuk user terdaftar.</h1>
      <p class="muted">Upload hanya untuk akun email yang sudah terverifikasi OTP. Link download bisa dibuat khusus user terdaftar atau publik, sesuai pilihan pengirim.</p>
      <p><a class="button-link" href="/login">Login</a></p>
      <p><a class="button-link secondary-link" href="/register">Daftar dengan email</a></p>
      <p class="small">Maksimal {format_bytes(MAX_FILE_BYTES)} per file, link paling lama 7 hari.</p>
    </main>
    """
    return page_html("TempShare", body)


def login_required_html(token):
    next_path = quote(f"/d/{token}", safe="")
    body = f"""
    <main class="card">
      <p class="eyebrow">TempShare</p>
      <h1>Login dulu ya</h1>
      <p class="muted">File ini hanya bisa diakses user terdaftar yang sudah terverifikasi email.</p>
      <p><a class="button-link" href="/login?next={next_path}">Login</a></p>
      <p class="small">Belum punya akun? <a href="/register">Daftar dengan email</a></p>
    </main>
    """
    return page_html("Login dulu", body)


def simple_html(title, message):
    body = f'<main class="card"><p class="eyebrow">TempShare</p><h1>{html.escape(title)}</h1><p class="muted">{html.escape(message)}</p><p><a href="/">Kembali ke TempShare</a></p></main>'
    return page_html(title, body)


def index_html(actor, files=None, base_url=""):
    csrf = html.escape(actor["csrf"])
    admin_link = '<p class="small"><a href="/admin">Buka admin panel</a></p>' if actor["kind"] == "admin" else ""
    files = files or []
    file_rows = []
    for row in files:
        downloads = f"{int(row['download_count'])}/{'∞' if int(row['max_downloads']) == 0 else int(row['max_downloads'])}"
        copy_button = ""
        if row["status"] == "ready":
            copy_button = f'<button class="copy-btn" type="button" data-copy-link="/d/{quote(row["token"])}" aria-label="Salin link download" title="Salin link download"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button>'
        link = f'<a class="share-url" href="/d/{quote(row["token"])}">{html.escape(share_url(base_url, row["token"]))}</a> {copy_button}' if row["status"] == "ready" else "-"
        file_actions = ""
        if row["status"] == "ready":
            file_actions = f'<div class="file-actions"><a href="/d/{quote(row["token"])}">Download</a> {copy_button}</div>'
        delete_action = ""
        if row["status"] in ("ready", "uploading"):
            delete_action = f'<form method="post" action="/my/files/{quote(row["upload_id"])}/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="danger inline-btn" type="submit">Hapus</button></form>'
        file_rows.append(
            f"<tr><td data-label=\"Nama\">{html.escape(row['filename'])}{file_actions}</td><td data-label=\"Status\">{html.escape(upload_status_label(row))}</td><td data-label=\"Ukuran\">{format_bytes(row['size'])}</td><td data-label=\"Download\">{downloads}</td><td data-label=\"Dibuat / kedaluwarsa\">{html.escape(format_wib(row['created_at']))}<br><span class=\"small\">exp {html.escape(upload_expiry_label(row))}</span></td><td data-label=\"Link\">{link}</td><td data-label=\"Aksi\">{delete_action}</td></tr>"
        )
    if not file_rows:
        file_rows.append('<tr><td colspan="7" class="muted">Belum ada file yang kamu upload.</td></tr>')
    files_html = f"""
      <h2>File saya</h2>
      <p class="muted">Daftar file yang pernah kamu upload, termasuk history yang sudah expired atau dihapus.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Nama</th><th>Status</th><th>Ukuran</th><th>Download</th><th>Dibuat / kedaluwarsa</th><th>Link</th><th>Aksi</th></tr></thead>
          <tbody>{''.join(file_rows)}</tbody>
        </table>
      </div>
    """
    body = f"""
    <main class="card">
      <p class="eyebrow">TempShare</p>
      <h1>Kirim file sementara, tanpa ribet.</h1>
      <p class="muted">Login sebagai {html.escape(actor['label'])}. Upload file, bagikan link, dan file terhapus otomatis saat kedaluwarsa. Maksimal {format_bytes(MAX_FILE_BYTES)} per file dan link paling lama 7 hari.</p>
      {admin_link}
      <form method="post" action="/logout" class="inline-form">
        <input type="hidden" name="csrf" value="{csrf}">
        <button class="inline-btn secondary" type="submit">Logout</button>
      </form>
      <div id="drop" class="drop">
        <strong>Tarik file ke sini</strong>
        <p class="muted">atau pilih file dari perangkatmu</p>
        <input id="file" type="file">
      </div>
      <div class="grid">
        <label>Masa berlaku
          <select id="expiry">
            <option value="1">1 jam</option>
            <option value="24" selected>24 jam</option>
            <option value="72">3 hari</option>
            <option value="168">7 hari</option>
          </select>
        </label>
        <label>Batas download
          <select id="maxDownloads">
            <option value="0" selected>Sampai kedaluwarsa</option>
            <option value="1">1 kali</option>
            <option value="5">5 kali</option>
            <option value="10">10 kali</option>
            <option value="25">25 kali</option>
          </select>
        </label>
      </div>
      <label>Password opsional
        <input id="password" type="password" autocomplete="new-password" placeholder="Kosongkan kalau tidak perlu">
      </label>
      <label class="checkbox">
        <input id="publicLink" type="checkbox">
        <span>Izinkan link publik tanpa login<br><span class="small">Kalau tidak dicentang, penerima harus login sebagai user terdaftar.</span></span>
      </label>
      <button id="uploadBtn" type="button">Upload dan buat link</button>
      <progress id="progress" value="0" max="100" hidden></progress>
      <p id="status" class="small"></p>
      <div id="result" class="result"></div>
      {files_html}
      <p class="small">Jangan upload file ilegal, berbahaya, atau melanggar hak orang lain. Link dapat dihapus sewaktu-waktu bila melanggar.</p>
    </main>
    <script>
    const MAX_FILE = {MAX_FILE_BYTES};
    const fileInput = document.getElementById('file');
    const drop = document.getElementById('drop');
    const btn = document.getElementById('uploadBtn');
    const statusEl = document.getElementById('status');
    const progress = document.getElementById('progress');
    const result = document.getElementById('result');
    let selected = null;
    async function copyLink(btn) {{
      const url = location.origin + btn.dataset.copyLink;
      try {{
        await navigator.clipboard.writeText(url);
      }} catch (err) {{
        const ta = document.createElement('textarea');
        ta.value = url; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      }}
      btn.classList.add('copied');
      btn.title = 'Link tersalin';
      setTimeout(() => {{ btn.classList.remove('copied'); btn.title = 'Salin link download'; }}, 1500);
    }}
    document.addEventListener('click', (event) => {{
      const btn = event.target.closest('[data-copy-link]');
      if (btn) copyLink(btn);
    }});
    function setFile(file) {{
      selected = file;
      statusEl.textContent = file ? `Dipilih: ${{file.name}} (${{formatBytes(file.size)}})` : '';
    }}
    function formatBytes(n) {{
      const units = ['B','KB','MB','GB']; let i = 0;
      while (n >= 1024 && i < units.length - 1) {{ n /= 1024; i++; }}
      return `${{n.toFixed(i ? 1 : 0)}} ${{units[i]}}`;
    }}
    fileInput.addEventListener('change', () => setFile(fileInput.files[0]));
    ['dragenter','dragover'].forEach(ev => drop.addEventListener(ev, e => {{ e.preventDefault(); drop.classList.add('drag'); }}));
    ['dragleave','drop'].forEach(ev => drop.addEventListener(ev, e => {{ e.preventDefault(); drop.classList.remove('drag'); }}));
    drop.addEventListener('drop', e => {{ const f = e.dataTransfer.files[0]; if (f) {{ fileInput.files = e.dataTransfer.files; setFile(f); }} }});
    async function jsonFetch(url, options) {{
      const res = await fetch(url, options);
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) throw new Error(data.error || `HTTP ${{res.status}}`);
      return data;
    }}
    btn.addEventListener('click', async () => {{
      result.style.display = 'none'; result.innerHTML = '';
      if (!selected) {{ statusEl.textContent = 'Pilih file dulu.'; return; }}
      if (selected.size > MAX_FILE) {{ statusEl.textContent = `File terlalu besar. Maksimal ${{formatBytes(MAX_FILE)}}.`; return; }}
      btn.disabled = true; progress.hidden = false; progress.value = 0;
      try {{
        statusEl.textContent = 'Menyiapkan upload...';
        const init = await jsonFetch('/api/uploads/init', {{
          method: 'POST', headers: {{'Content-Type':'application/json'}},
          body: JSON.stringify({{
            filename: selected.name,
            size: selected.size,
            expiry_hours: Number(document.getElementById('expiry').value),
            max_downloads: Number(document.getElementById('maxDownloads').value),
            password: document.getElementById('password').value,
            public_link: document.getElementById('publicLink').checked
          }})
        }});
        const chunkSize = init.chunk_bytes || 4194304;
        let offset = 0;
        while (offset < selected.size) {{
          const chunk = selected.slice(offset, offset + chunkSize);
          const data = await jsonFetch(`/api/uploads/${{init.upload_id}}/chunks?offset=${{offset}}`, {{
            method: 'POST', headers: {{'Content-Type':'application/octet-stream'}}, body: chunk
          }});
          offset = data.received;
          progress.value = Math.round((offset / selected.size) * 100);
          statusEl.textContent = `Mengupload ${{progress.value}}%...`;
        }}
        const done = await jsonFetch(`/api/uploads/${{init.upload_id}}/complete`, {{method:'POST'}});
        const shareUrl = location.origin + done.share_path;
        const deleteUrl = location.origin + '/delete/' + init.delete_token;
        const accessNote = done.login_required ? '<br><span class="small">Penerima harus login sebagai user terdaftar.</span>' : '<br><span class="small">Link ini publik untuk siapa pun yang punya link.</span>';
        result.innerHTML = `<strong>Link download:</strong><br><a href="${{shareUrl}}">${{shareUrl}}</a> <button class="copy-btn" type="button" data-copy-link="${{done.share_path}}" aria-label="Salin link download" title="Salin link download"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg></button>${{accessNote}}<br><br><strong>Link hapus (simpan sendiri):</strong><br><a href="${{deleteUrl}}">${{deleteUrl}}</a>`;
        result.style.display = 'block';
        statusEl.textContent = 'Selesai. Link siap dibagikan.';
      }} catch (err) {{
        statusEl.textContent = err.message || 'Upload gagal.';
      }} finally {{
        btn.disabled = false;
      }}
    }});
    </script>
    """
    return page_html("TempShare", body)


def setup_admin():
    init_db()
    with LOCK:
        with db_connect() as conn:
            existing = conn.execute("SELECT username FROM admin_users WHERE username='admin'").fetchone()
            if existing:
                return 3
            password = secrets.token_urlsafe(18)
            create_admin_user(conn, "admin", password)
    print(password)
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "setup-admin":
        raise SystemExit(setup_admin())
    init_db()
    cleanup()
    thread = threading.Thread(target=cleanup_loop, daemon=True)
    thread.start()
    server = ThreadingHTTPServer((HOST, PORT), TempShareHandler)
    print(f"TempShare listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
