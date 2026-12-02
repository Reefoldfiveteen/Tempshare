import http.cookiejar
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:18091"
DATA_DIR = "/tmp/tempshare-otp-test-data"
APP = os.path.join(os.path.dirname(__file__), "app.py")
captured = []

class SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 localhost SMTP ready\r\n")
        data_lines = []
        in_data = False
        while True:
            line = self.rfile.readline()
            if not line:
                break
            if in_data:
                if line.strip() == b".":
                    captured.append(b"".join(data_lines).decode("utf-8", "ignore"))
                    self.wfile.write(b"250 OK\r\n")
                    in_data = False
                else:
                    data_lines.append(line)
                continue
            upper = line.upper()
            if upper.startswith(b"AUTH LOGIN"):
                self.wfile.write(b"334 VXNlcm5hbWU6\r\n")
                self.rfile.readline()
                self.wfile.write(b"334 UGFzc3dvcmQ6\r\n")
                self.rfile.readline()
                self.wfile.write(b"235 Authentication successful\r\n")
            elif upper.startswith(b"EHLO") or upper.startswith(b"HELO"):
                self.wfile.write(b"250-localhost\r\n250 AUTH LOGIN\r\n")
            elif upper.startswith(b"MAIL FROM") or upper.startswith(b"RCPT TO") or upper.startswith(b"RSET"):
                self.wfile.write(b"250 OK\r\n")
            elif upper.startswith(b"DATA"):
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                in_data = True
            elif upper.startswith(b"QUIT"):
                self.wfile.write(b"221 Bye\r\n")
                break
            else:
                self.wfile.write(b"250 OK\r\n")

smtp_server = socketserver.ThreadingTCPServer(("127.0.0.1", 18025), SMTPHandler)
threading.Thread(target=smtp_server.serve_forever, daemon=True).start()

env = os.environ.copy()
env.update({
    "TEMPSHARE_HOST": "127.0.0.1",
    "TEMPSHARE_PORT": "18091",
    "TEMPSHARE_DATA_DIR": DATA_DIR,
    "TEMPSHARE_MAX_FILE_BYTES": "1048576",
    "TEMPSHARE_MAX_STORAGE_BYTES": "10485760",
    "TEMPSHARE_SMTP_HOST": "127.0.0.1",
    "TEMPSHARE_SMTP_PORT": "18025",
    "TEMPSHARE_SMTP_USERNAME": "test@example.com",
    "TEMPSHARE_SMTP_PASSWORD": "test-password",
    "TEMPSHARE_SMTP_FROM": "TempShare <test@example.com>",
    "TEMPSHARE_SMTP_TLS": "0",
    "TEMPSHARE_SMTP_ENV_FILE": "/tmp/no-smtp-env-file",
})
subprocess.run(["rm", "-rf", DATA_DIR], check=False)
setup = subprocess.run([sys.executable, APP, "setup-admin"], env=env, text=True, capture_output=True, check=True)
admin_password = setup.stdout.strip()
proc = subprocess.Popen([sys.executable, APP], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def req(method, path, body=None, headers=None):
    data = body
    if isinstance(body, dict):
        data = json.dumps(body).encode()
        headers = {**(headers or {}), "Content-Type": "application/json"}
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    try:
        with opener.open(r, timeout=10) as resp:
            return resp.status, resp.geturl(), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.geturl(), e.read()

try:
    for _ in range(50):
        try:
            status, _, _ = req("GET", "/healthz")
            if status == 200:
                break
        except Exception:
            time.sleep(0.1)
    status, url, body = req("GET", "/register")
    assert status == 200 and body.index(b"<label>Email") < body.index(b"<label>Username") < body.index(b"<label>Password") < body.index(b"<label>Konfirmasi password") < body.index(b"<label>OTP") < body.index(b">Request<") < body.index(b">Daftar<") and b"passwordStatus" in body and b"Konfirmasi password cocok" in body and b"is-valid" in body and b"password-status" in body
    status, url, body = req("POST", "/api/register/request-otp", {"email": "otp@example.com", "username": "otpuser", "password": "otp-password-123", "confirm_password": "otp-password-123"})
    assert status == 200 and json.loads(body).get("ok"), (status, body[:200])
    assert captured, "no OTP email captured"
    code = re.search(r"\b(\d{6})\b", captured[-1]).group(1)
    form = urllib.parse.urlencode({"email": "otp@example.com", "username": "otpuser", "password": "otp-password-123", "confirm_password": "otp-password-123", "code": code}).encode()
    status, url, body = req("POST", "/register", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/") and b"Login sebagai" in body, (status, url, body[:200])
    payload = b"otp verified upload" * 10
    status, _, body = req("POST", "/api/uploads/init", {"filename": "otp.txt", "size": len(payload), "expiry_hours": 1, "public_link": True})
    init = json.loads(body); assert status == 200, init
    req("POST", f"/api/uploads/{init['upload_id']}/chunks?offset=0", payload, {"Content-Type": "application/octet-stream"})
    status, _, body = req("POST", f"/api/uploads/{init['upload_id']}/complete")
    assert status == 200, body
    share_path = json.loads(body)["share_path"]
    status, url, body = req("GET", "/")
    assert status == 200 and b"File saya" in body and b"otp.txt" in body and b"Aktif" in body and b">Download<" in body and b"data-copy-link" in body and b"http://127.0.0.1:18091/d/" in body
    status, url, body = req("GET", f"/preview/{init['upload_id']}")
    assert status == 200 and body == payload
    status, url, body = req("GET", share_path)
    assert status == 200 and b"Preview file" in body
    status, url, body = req("POST", share_path + "/preview", b"", {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and body == payload
    admin_jar = http.cookiejar.CookieJar()
    admin_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(admin_jar))
    def admin_req(method, path, body=None, headers=None):
        data = body
        if isinstance(body, dict):
            data = json.dumps(body).encode()
            headers = {**(headers or {}), "Content-Type": "application/json"}
        r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
        try:
            with admin_opener.open(r, timeout=10) as resp:
                return resp.status, resp.geturl(), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read()
    form = urllib.parse.urlencode({"username": "admin", "password": admin_password, "next": "/"}).encode()
    status, url, body = admin_req("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and b"otpuser" in body and b"Waktu daftar" in body and b"WIB" in body and b"tersimpan hash" in body and b"Permanen" in body and b"data-copy-link" in body and b"data-label" in body
    csrf = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
    form = urllib.parse.urlencode({"csrf": csrf, "duration": "permanent"}).encode()
    status, url, body = admin_req("POST", f"/admin/uploads/{init['upload_id']}/expiry", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/admin") and b"Permanen" in body
    status, url, body = req("GET", "/")
    assert status == 200 and b"otp.txt" in body and b"Permanen" in body
    status, url, body = admin_req("GET", "/admin")
    csrf = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
    user_id = re.search(rb'/admin/users/(\d+)/reset-password', body).group(1).decode()
    form = urllib.parse.urlencode({"csrf": csrf, "new_password": "new-password-456"}).encode()
    status, url, body = admin_req("POST", f"/admin/users/{user_id}/reset-password", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/admin")
    status, url, body = req("GET", "/")
    assert b"Daftar dengan email" in body
    form = urllib.parse.urlencode({"username": "otpuser", "password": "new-password-456", "next": "/"}).encode()
    status, url, body = req("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and b"Login sebagai" in body
    print("OTP LOCAL TEST OK")
finally:
    proc.terminate()
    smtp_server.shutdown()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)
    if out:
        print(out)
