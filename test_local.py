import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:18088"
DATA_DIR = "/tmp/tempshare-test-data"

def req(method, path, body=None, headers=None):
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        headers = {**(headers or {}), "Content-Type": "application/json"}
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(r, timeout=10) as resp:
        return resp.status, resp.headers, resp.read()

env = os.environ.copy()
env.update({
    "TEMPSHARE_HOST": "127.0.0.1",
    "TEMPSHARE_PORT": "18088",
    "TEMPSHARE_DATA_DIR": DATA_DIR,
    "TEMPSHARE_MAX_FILE_BYTES": "1048576",
    "TEMPSHARE_MAX_STORAGE_BYTES": "10485760",
})
subprocess.run(["rm", "-rf", DATA_DIR], check=False)
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "app.py")], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    for _ in range(50):
        try:
            status, _, body = req("GET", "/healthz")
            if status == 200:
                break
        except Exception:
            time.sleep(0.1)
    else:
        raise RuntimeError("server did not start")
    payload = b"hello tempshare" * 1000
    status, _, body = req("POST", "/api/uploads/init", {"filename": "hello.txt", "size": len(payload), "expiry_hours": 1, "max_downloads": 1, "password": "secret"})
    init = json.loads(body)
    assert status == 200, init
    status, _, body = req("POST", f"/api/uploads/{init['upload_id']}/chunks?offset=0", payload, {"Content-Type": "application/octet-stream"})
    assert status == 200, body
    status, _, body = req("POST", f"/api/uploads/{init['upload_id']}/complete")
    done = json.loads(body)
    assert status == 200, done
    share_path = done["share_path"]
    status, _, body = req("GET", share_path)
    assert status == 200 and b"hello.txt" in body
    form = urllib.parse.urlencode({"password": "secret"}).encode()
    status, headers, body = req("POST", share_path + "/download", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200 and body == payload, (status, body[:100])
    # One-time download should now be gone.
    try:
        req("GET", share_path)
        raise AssertionError("one-time link still available")
    except urllib.error.HTTPError as e:
        assert e.code == 410, e.code
    print("LOCAL TEST OK")
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)
    if out:
        print(out)
