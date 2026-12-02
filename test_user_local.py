import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:18090"
DATA_DIR = "/tmp/tempshare-user-test-data"
APP = os.path.join(os.path.dirname(__file__), "app.py")
env = os.environ.copy()
env.update({
    "TEMPSHARE_HOST": "127.0.0.1",
    "TEMPSHARE_PORT": "18090",
    "TEMPSHARE_DATA_DIR": DATA_DIR,
    "TEMPSHARE_MAX_FILE_BYTES": "1048576",
    "TEMPSHARE_MAX_STORAGE_BYTES": "10485760",
})
subprocess.run(["rm", "-rf", DATA_DIR], check=False)
setup = subprocess.run([sys.executable, APP, "setup-admin"], env=env, text=True, capture_output=True, check=True)
admin_password = setup.stdout.strip()
proc = subprocess.Popen([sys.executable, APP], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

def make_opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def req(opener, method, path, body=None, headers=None):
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
    anon = make_opener()
    for _ in range(50):
        try:
            status, _, _ = req(anon, "GET", "/healthz")
            if status == 200:
                break
        except Exception:
            time.sleep(0.1)
    status, _, body = req(anon, "GET", "/")
    assert status == 200 and b"Daftar dengan email" in body
    status, _, body = req(anon, "POST", "/api/uploads/init", {"filename": "x.txt", "size": 3, "expiry_hours": 1})
    assert status == 401, body
    form = urllib.parse.urlencode({"email": "user@example.com", "password": "user-password-123", "confirm_password": "user-password-123"}).encode()
    status, _, body = req(anon, "POST", "/register", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and b"menunggu persetujuan admin" in body
    user = make_opener()
    form = urllib.parse.urlencode({"username": "user@example.com", "password": "user-password-123", "next": "/"}).encode()
    status, _, body = req(user, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 403 and b"menunggu persetujuan admin" in body
    admin = make_opener()
    form = urllib.parse.urlencode({"username": "admin", "password": admin_password, "next": "/"}).encode()
    status, url, body = req(admin, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/admin") and b"user@example.com" in body
    csrf = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
    user_id = re.search(rb'/admin/users/(\d+)/approve', body).group(1).decode()
    form = urllib.parse.urlencode({"csrf": csrf}).encode()
    status, url, body = req(admin, "POST", f"/admin/users/{user_id}/approve", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and b"active" in body
    form = urllib.parse.urlencode({"username": "user@example.com", "password": "user-password-123", "next": "/"}).encode()
    status, url, body = req(user, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/") and b"user@example.com" in body
    payload = b"registered only" * 10
    status, _, body = req(user, "POST", "/api/uploads/init", {"filename": "private.txt", "size": len(payload), "expiry_hours": 1, "max_downloads": 0, "password": "", "public_link": False})
    init = json.loads(body); assert status == 200, init
    req(user, "POST", f"/api/uploads/{init['upload_id']}/chunks?offset=0", payload, {"Content-Type": "application/octet-stream"})
    status, _, body = req(user, "POST", f"/api/uploads/{init['upload_id']}/complete")
    done = json.loads(body); assert status == 200 and done["login_required"] == 1
    status, _, body = req(anon, "GET", done["share_path"])
    assert status == 401 and b"Login dulu" in body
    status, _, body = req(user, "POST", done["share_path"] + "/download", b"", {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and body == payload
    payload2 = b"public link" * 10
    status, _, body = req(user, "POST", "/api/uploads/init", {"filename": "public.txt", "size": len(payload2), "expiry_hours": 1, "max_downloads": 0, "password": "", "public_link": True})
    init2 = json.loads(body); assert status == 200, init2
    req(user, "POST", f"/api/uploads/{init2['upload_id']}/chunks?offset=0", payload2, {"Content-Type": "application/octet-stream"})
    status, _, body = req(user, "POST", f"/api/uploads/{init2['upload_id']}/complete")
    done2 = json.loads(body); assert status == 200 and done2["login_required"] == 0
    status, _, body = req(anon, "POST", done2["share_path"] + "/download", b"", {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and body == payload2
    print("USER ACCESS LOCAL TEST OK")
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)
    if out:
        print(out)
