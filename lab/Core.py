"""Hosted CI only. No real subscriptions, TUN, system proxy or public targets."""
import hashlib
import http.client
import json
import secrets
import io
import os
from pathlib import Path
import shutil
import select
import socket
import subprocess
import time
import urllib.request
import zipfile

ROOT = Path.cwd()
UP = ("127.0.0.1", 38651)
IN = ("127.0.0.1", 38650)
TARGETS = [("127.0.0.1", 38652), ("127.0.0.2", 38651), ("::1", 38652)]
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


def probe(target, expected):
    host, port = target
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    with socket.create_connection(IN, timeout=4) as client:
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\nprobe".encode())
        ready, _, _ = select.select([client, *listeners.values()], [], [], 6)
        # Mihomo may acknowledge CONNECT before dialing, so observe the actual sink.
        if client in ready:
            client.recv(4096)

        hits = select.select(list(listeners.values()), [], [], 2)[0]
        observed = [key for key, value in listeners.items() if value in hits]
        print("target", target, "observed", observed, "expected", expected, flush=True)
        if observed != ([expected] if expected else []):
            raise RuntimeError("Wrong outbound endpoint")
        if expected:
            with listeners[expected].accept()[0] as peer:
                peer.settimeout(3)
                if expected == UP:
                    if not peer.recv(4096).startswith(b"CONNECT "):
                        raise RuntimeError("Expected HTTP proxy handshake")
                    peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        else:
            try:
                if client.recv(4096) != b"":
                    raise RuntimeError("Unexpected response")
            except ConnectionResetError:
                pass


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


def ingress(path, expected):
    subprocess.run([str(ROOT / path), "ingress", expected], check=True, timeout=5)


def policy(kind):
    subprocess.run([str(ROOT / "Policy.exe"), "0", "none", kind], check=True, timeout=8)


def shared(token):
    client = "GuardTestClient.exe"
    future = "next/GuardTestClient.exe"
    ingress(client, "pass")
    if switch(token, "direct") == "direct":
        policy("hold")
    ingress(client, "block")
    Path("next").mkdir()
    shutil.copyfile(client, future)
    ingress(future, "block")
    ingress("Control.exe", "pass")
    probe(TARGETS[0], TARGETS[0])
    switch(token, "rule")
    # Observing rule mode alone must not lift a hold.
    ingress(future, "block")
    probe(TARGETS[0], UP)
    policy("cleanup")
    ingress(client, "pass")
    ingress(future, "pass")
    print("Shared core: targeted hold and explicit recovery passed")


def run(mode, protected, shared_test=False):
    token = secrets.token_hex(24)
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: {mode}
ipv6: true
log-level: warning
proxies:
  - {{name: TestNode, type: http, server: 127.0.0.1, port: 38651}}
rules:
  - MATCH,TestNode
""", encoding="ascii")
    proc = subprocess.Popen([str(ROOT / "GuardLabCore.exe"), "-d", str(ROOT)])
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Core stopped")
            try:
                socket.create_connection(IN, timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Core failed to listen")
        if shared_test:
            shared(token)
            return
        for current in (["rule", "direct", "rule"] if mode == "rule" else [mode]):
            switch(token, current)
            print("Confirmed mode", current, "restricted", protected, flush=True)
            for target in TARGETS:
                probe(target, UP if current == "rule" else None if protected else target)
                if proc.poll() is not None:
                    raise RuntimeError("Core exited during probe")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    prepare()
    listeners = {ep: socket.create_server(ep, family=socket.AF_INET6 if ":" in ep[0] else socket.AF_INET)
                 for ep in [UP, *TARGETS]}
    run("direct", False)
    run("rule", False, shared_test=True)
    policy("core")
    run("rule", True)
    run("direct", True)
    policy("cleanup")
    run("direct", False)
