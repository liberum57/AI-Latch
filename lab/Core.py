"""Hosted CI only. No real subscriptions, TUN, system proxy or public targets."""
from concurrent.futures import ThreadPoolExecutor
import threading
import contextlib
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


def probe(target, expected, entrance=IN):
    host, port = target
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    with socket.create_connection(entrance, timeout=6) as client:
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


@contextlib.contextmanager
def flow(name, kind):
    with subprocess.Popen([str(ROOT / name), "stream", kind], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            if kind == "udp":
                yield proc, udp
            else:
                sink = UP if kind == "pin" else TARGETS[0]
                ready = select.select(list(listeners.values()), [], [], 6)[0]
                if ready != [listeners[sink]]:
                    raise RuntimeError("Wrong or missing stream endpoint")
                with listeners[sink].accept()[0] as peer:
                    peer.settimeout(4)
                    if sink == UP:
                        header = b""
                        while b"\r\n\r\n" not in header:
                            chunk = peer.recv(4096)
                            if not chunk or len(header) > 8192:
                                raise RuntimeError("Incomplete proxy handshake")
                            header += chunk
                        if not header.startswith(b"CONNECT 127.0.0.1:38652 "):
                            raise RuntimeError("Unexpected proxy target")
                        peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    yield proc, peer
        finally:
            proc.stdin.close()
            if proc.wait(timeout=6):
                raise RuntimeError("Stream client failed")


def marker(pair, byte, expect):
    proc, peer = pair
    proc.stdin.write(byte + b"\n")
    proc.stdin.flush()
    if proc.stdout.readline().strip() != b"attempted " + byte:
        raise RuntimeError("Missing send confirmation")
    peer.settimeout(4 if expect else 1.2)
    try:
        data = peer.recv(10)
    except (ConnectionResetError, TimeoutError):
        data = b""
    print("marker", byte, "received", data, flush=True)
    if data != (byte if expect else b"") or proc.poll() is not None:
        raise RuntimeError("Unexpected established-flow delivery")


def downlink(pair, byte, expect):
    proc, peer = pair
    try:
        peer.sendall(byte)
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        if expect:
            raise
    proc.stdin.write(b"read\n")
    proc.stdin.flush()
    observed = proc.stdout.readline().strip()
    print("downlink", byte, observed, flush=True)
    if observed != (b"received " + byte if expect else b"closed"):
        raise RuntimeError("Unexpected established download")


def monitor(token, ready):
    # Independent reader. No notification from switch(). Timeouts fail the test.
    deadline = time.perf_counter() + 8
    while time.perf_counter() < deadline:
        conn = http.client.HTTPConnection("127.0.0.1", 38653, timeout=2)
        try:
            conn.request("GET", "/configs", headers={"Authorization": "Bearer " + token})
            mode = json.load(conn.getresponse())["mode"]
        finally:
            conn.close()
        if mode == "direct":
            seen = time.perf_counter()
            policy("hold")
            return seen, time.perf_counter()
        if mode != "rule":
            raise RuntimeError("Unrecognized lab mode")
        ready.set()
        time.sleep(0.25)
    raise RuntimeError("Direct mode not detected")


def latency(token, delay):
    client = "GuardTestClient.exe"
    policy("pin")
    with ThreadPoolExecutor(max_workers=1) as pool, flow(client, "pin") as existing:
        marker(existing, b"N", True)
        ready = threading.Event()
        event = pool.submit(monitor, token, ready)
        if not ready.wait(3):
            raise RuntimeError("No baseline")
        time.sleep(delay)
        start = time.perf_counter()
        switch(token, "direct")
        seen, held = event.result(timeout=10)
        print("LAB ms request-to-detection %.2f detection-to-hold %.2f total %.2f" %
                  ((seen-start)*1000, (held-seen)*1000, (held-start)*1000), flush=True)
        ingress(client, "block")
        marker(existing, b"O", False)
        switch(token, "rule")
    policy("cleanup")


def continuous(token):
    client = "GuardTestClient.exe"
    switch(token, "direct")
    with flow(client, "mixed") as old, flow("Control.exe", "mixed") as ordinary:
        marker(old, b"A", True)
        marker(ordinary, b"B", True)
        downlink(old, b"a", True)
        downlink(ordinary, b"b", True)
        with flow(client, "udp") as datagram:
            marker(datagram, b"C", True)
            start = time.perf_counter()
            policy("hold")
            print("Hold command to exit ms", round((time.perf_counter()-start)*1000, 2))
            downlink(old, b"d", False)
            downlink(ordinary, b"f", True)
            marker(old, b"D", False)
            marker(datagram, b"E", False)
            marker(ordinary, b"F", True)
    policy("cleanup")
    switch(token, "rule")
    policy("pin")
    ingress(client, "block")
    subprocess.run([str(ROOT / client), "ingress", "block", "target"], check=True, timeout=5)
    with flow(client, "pin") as existing:
        marker(existing, b"G", True)
        switch(token, "direct")
        with flow("Control.exe", "mixed") as ordinary:
            marker(ordinary, b"H", True)
            marker(existing, b"I", True)
            with flow(client, "pin") as fresh:
                marker(fresh, b"J", True)
                downlink(existing, b"i", True)
                downlink(fresh, b"j", True)
                policy("hold")
                downlink(fresh, b"k", False)
                downlink(existing, b"l", False)
                marker(fresh, b"K", False)
                marker(existing, b"L", False)
                marker(ordinary, b"M", True)
    policy("cleanup")
    switch(token, "rule")


def upstream_failure(token):
    # Deliberately close only the mock upstream on the disposable test host.
    switch(token, "direct")
    listeners.pop(UP).close()
    try:
        probe(TARGETS[0], None, ("127.0.0.1", 38654))
        probe(TARGETS[0], TARGETS[0])
    finally:
        listeners[UP] = socket.create_server(UP)
    probe(TARGETS[0], UP, ("127.0.0.1", 38654))
    switch(token, "rule")
    print("Pinned upstream outage and recovery passed")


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
listeners:
  - {{name: GuardTestIn, type: mixed, listen: 127.0.0.1, port: 38654, proxy: TestNode}}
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
            for delay in [0, 0.08, 0.17]:
                latency(token, delay)
            continuous(token)
            shared(token)
            upstream_failure(token)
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
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 38655))
    listeners = {ep: socket.create_server(ep, family=socket.AF_INET6 if ":" in ep[0] else socket.AF_INET)
                 for ep in [UP, *TARGETS]}
    run("direct", False)
    run("rule", False, shared_test=True)
    policy("core")
    run("rule", True)
    run("direct", True)
    policy("cleanup")
    run("direct", False)
