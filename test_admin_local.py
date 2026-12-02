import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:18089"
DATA_DIR = "/tmp/tempshare-admin-test-data"
APP = os.path.join(os.path.dirname(__file__), "app.py")
env = os.environ.copy()
env.update({
    "TEMPSHARE_HOST": "127.0.0.1",
    "TEMPSHARE_PORT": "18089",
    "TEMPSHARE_DATA_DIR": DATA_DIR,
    "TEMPSHARE_MAX_FILE_BYTES": "1048576",
    "TEMPSHARE_MAX_STORAGE_BYTES": "10485760",
})
subprocess.run(["rm", "-rf", DATA_DIR], check=False)
setup = subprocess.run([sys.executable, APP, "setup-admin"], env=env, text=True, capture_output=True, check=True)
password = setup.stdout.strip()
assert len(password) >= 20
proc = subprocess.Popen([sys.executable, APP], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def req(method, path, body=None, headers=None, opener_obj=None):
    data = body
    if isinstance(body, dict):
        data = json.dumps(body).encode()
        headers = {**(headers or {}), "Content-Type": "application/json"}
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    op = opener_obj or opener
    with op.open(r, timeout=10) as resp:
        return resp.status, resp.geturl(), resp.read()

try:
    for _ in range(50):
        try:
            status, _, body = req("GET", "/healthz")
            if status == 200:
                break
        except Exception:
            time.sleep(0.1)
    status, url, body = req("GET", "/admin")
    assert status == 200 and url.endswith("/login") and b"Login" in body
    form = urllib.parse.urlencode({"username": "admin", "password": password}).encode()
    status, url, body = req("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/admin") and b"Admin panel" in body
    csrf = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
    payload = b"admin delete test" * 10
    status, _, body = req("POST", "/api/uploads/init", {"filename": "admin-test.txt", "size": len(payload), "expiry_hours": 1, "max_downloads": 0, "password": ""})
    init = json.loads(body)
    req("POST", f"/api/uploads/{init['upload_id']}/chunks?offset=0", payload, {"Content-Type": "application/octet-stream"})
    req("POST", f"/api/uploads/{init['upload_id']}/complete")
    status, _, body = req("GET", "/admin")
    assert b"admin-test.txt" in body
    form = urllib.parse.urlencode({"csrf": csrf}).encode()
    status, url, body = req("POST", f"/admin/delete/{init['upload_id']}", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and url.endswith("/admin") and b"admin-test.txt" in body and b"Dihapus" in body
    print("ADMIN LOCAL TEST OK")
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)
    if out:
        print(out)
