"""The pinned Mihomo build and its test controller. Hosted CI only, no real subscriptions."""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import urllib.request
import zipfile

ROOT = Path.cwd()
URL = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip"
SHA = "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609"


def prepare():
    if (os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or os.getenv("GITHUB_ACTIONS") != "true"
            or ROOT.parent != Path(os.environ["RUNNER_TEMP"]) or not ROOT.name.startswith("GuardLab-")):
        raise RuntimeError("Isolated hosted runner required")
    with urllib.request.urlopen(URL, timeout=40) as reply:
        archive = reply.read()
    if hashlib.sha256(archive).hexdigest() != SHA:
        raise RuntimeError("Unexpected Mihomo digest")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        exe, = [item for item in z.namelist() if item.endswith(".exe")]
        Path("GuardLabCore.exe").write_bytes(z.read(exe))


def switch(token, mode):
    conn = http.client.HTTPConnection("127.0.0.1", 38653, timeout=4)
    try:
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        conn.request("PATCH", "/configs", json.dumps({"mode": mode}), headers)
        response = conn.getresponse()
        response.read()
        if response.status != 204:
            raise RuntimeError("Test mode switch failed")
        conn.request("GET", "/configs", headers=headers)
        observed = json.load(conn.getresponse())["mode"]
        if observed != mode:
            raise RuntimeError("Mode switch not confirmed")
        return observed
    finally:
        conn.close()
