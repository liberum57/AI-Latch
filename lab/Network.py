"""The real service beside a core configured like a normal Clash Verge installation:
all routes, strict routing, fake addresses and DNS takeover. Then the network changes.

Hosted disposable machines only. Protected traffic targets documentation addresses and a
reserved name, and ends at local mock upstreams.
"""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import threading
import time

from Core import ROOT, prepare
from Product import APP, CLIENT, INSTALLED, guard, pid, status, until
import Steer
from Steer import case, shell

ADDRESS, NAME = "192.0.2.42", "app.guard-test.example"
AI, ORDINARY = 38700, 38701  # the target port tells protected and ordinary flows apart


class Upstream:
    """SOCKS5 server that answers by itself. Records every requested target."""
    def __init__(self, port):
        self.seen, self.sock = [], socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                peer = self.sock.accept()[0]
            except OSError:
                return  # closed on purpose
            threading.Thread(target=self.serve, args=(peer,), daemon=True).start()

    def serve(self, peer):
        with contextlib.suppress(OSError, RuntimeError), peer:
            read = lambda n: Steer.Plain.exact(peer, n)  # noqa: E731
            read(read(2)[1])
            peer.sendall(b"\x05\x00")
            kind = read(4)[3]
            host = read(read(1)[0]).decode() if kind == 3 else socket.inet_ntop(
                socket.AF_INET if kind == 1 else socket.AF_INET6, read(4 if kind == 1 else 16))
            self.seen.append((host, int.from_bytes(read(2), "big")))
            peer.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            while data := peer.recv(1):
                if data == b"P":
                    block = bytes(1 << 20)
                    for _ in range(read(1)[0]):
                        peer.sendall(block)
                else:
                    peer.sendall(data)


class Wire:
    """Sees packets on the physical adapter itself, below every routing decision."""
    def __init__(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("168.63.129.16", 53))
            self.address = probe.getsockname()[0]
        self.count = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self.sock.bind((self.address, 0))
        self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        target = socket.inet_aton(ADDRESS)
        while True:
            try:
                self.count += self.sock.recv(65535)[16:20] == target
            except OSError:
                time.sleep(0.2)


def talk(exe, host, port):
    return subprocess.Popen([str(exe), "talk", host, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def answer(proc):
    return proc.stdout.readline().strip()


def once(exe, host, port, upstream, expected):
    for attempt in range(6):
        upstream.seen.clear()
        with talk(exe, host, port) as proc:
            line = answer(proc)
            proc.stdin.close()
        if line == "ok":
            if (expected, port) not in upstream.seen:
                raise RuntimeError(f"Wrong upstream or target: {upstream.seen}")
            return
        time.sleep(1)
    raise RuntimeError("No answer: " + line)


def offline(exe=CLIENT):
    for host in (ADDRESS, NAME):
        with talk(exe, host, AI) as proc:
            line = answer(proc)
            proc.stdin.close()
        if line == "ok":
            raise RuntimeError("Connected although no entry exists")


def again(proc):
    proc.stdin.write("\n")
    proc.stdin.flush()
    line = answer(proc)
    if line != "ok":
        raise RuntimeError("Connection was lost: " + line)


@contextlib.contextmanager
def watched(name, other, wire):
    """Three clients keep connecting while something breaks."""
    stop, tries = threading.Event(), []

    def push():
        while not stop.is_set():
            proc = talk(CLIENT, NAME if len(tries) % 2 else ADDRESS, AI)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.communicate(timeout=1.5)
            proc.kill()
            tries.append(1)

    other.seen.clear()
    before = wire.count
    threads = [threading.Thread(target=push) for _ in range(3)]
    for thread in threads:
        thread.start()
    time.sleep(1)
    try:
        yield
        time.sleep(2)
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    leaked = [item for item in other.seen if item[1] == AI]
    print(f"LEAK {name}: attempts {len(tries)}, shared path {len(leaked)}, physical packets {wire.count - before}", flush=True)
    if leaked or wire.count != before or not tries:
        raise RuntimeError("Protected traffic escaped")


def breaking(name, other, wire, action):
    def body():
        with watched(name, other, wire):
            action()
    case(f"{name}: nothing escapes", body)


def core(token, stack="mixed", mtu=9000):
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
ipv6: false
log-level: warning
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver: [168.63.129.16]
  nameserver: [168.63.129.16]
tun:
  enable: true
  device: LabMain
  stack: mixed
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-hijack: ['any:53']
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
  - {{name: OtherNode, type: socks5, server: 127.0.0.1, port: 38658, udp: true}}
listeners:
  - name: AI-Guard
    type: tun
    device: AI-Guard
    stack: {stack}
    mtu: {mtu}
    proxy: LabNode
    auto-route: false
    auto-detect-interface: false
    dns-hijack: ['any:53', 'tcp://any:53']
    inet4-address: [198.19.255.1/30]
    inet6-address: ['fdfe:dcba:9877::1/126']
rules:
  - DOMAIN-SUFFIX,guard-test.example,OtherNode
  - IP-CIDR,192.0.2.0/24,OtherNode,no-resolve
  - MATCH,DIRECT
""", encoding="ascii")
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(ROOT)])


def reload(token):
    conn = http.client.HTTPConnection("127.0.0.1", 38653, timeout=30)
    conn.request("PUT", "/configs?force=true", json.dumps({"path": "", "payload": ""}),
                 {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    if conn.getresponse().status != 204:
        raise RuntimeError("Reload failed")
    conn.close()


def protected(what, limit=40):
    until(lambda: status().get("state") == "protected", what, limit)


def pull(label, exe, port):
    out = subprocess.check_output([str(exe), "pull", ADDRESS, str(port), "200"], text=True, timeout=60).strip()
    print("SPEED", label, out, flush=True)


def online():
    shell("for($i=0;$i -lt 5;$i++){try{Invoke-WebRequest https://github.com -UseBasicParsing -TimeoutSec 4|Out-Null;exit 0}"
          "catch{sleep 1}};exit 1")


def main():
    wire = Wire()
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    control = ROOT / "Control.exe"
    with talk(CLIENT, ADDRESS, AI) as proc:
        proc.stdin.close()
    if not wire.count:
        raise RuntimeError("The packet observer does not see a direct attempt")
    print("CONTROL direct attempt seen on the physical adapter:", wire.count, flush=True)
    node, other = Upstream(38657), Upstream(38658)
    token = secrets.token_hex(24)
    proc = core(token)  # the proxy is already running when the product arrives
    try:
        Steer.index("AI-Guard")
        guard("install")
        case("installed beside a running core", protected, "install to protected")
        case("name resolved to a fake address keeps its name", once, CLIENT, NAME, AI, node, NAME)
        case("address uses the dedicated entry", once, CLIENT, ADDRESS, AI, node, ADDRESS)
        case("ordinary name keeps the shared path", once, control, NAME, ORDINARY, other, NAME)
        case("ordinary address keeps the shared path", once, control, ADDRESS, ORDINARY, other, ADDRESS)
        case("ordinary direct access works", shell, "Invoke-WebRequest https://github.com -UseBasicParsing -TimeoutSec 20 | Out-Null")
        for label, exe, port in (("dedicated entry", CLIENT, AI), ("shared path", control, ORDINARY)):
            case("throughput " + label, pull, label, exe, port)

        held = talk(CLIENT, NAME, AI)
        case("long connection opened", lambda: answer(held) == "ok" or 1 / 0)
        old = pid()
        subprocess.run(["taskkill", "/F", "/PID", str(old)], check=True, timeout=10, capture_output=True)
        case("service crash recovered", until, lambda: pid() not in (0, old) and status().get("state") == "protected", "crash")
        case("long connection survives a service crash", again, held)
        guard("install")
        case("long connection survives an upgrade", again, held)
        new = APP / "app-3.0" / "GuardTestClient.exe"
        new.parent.mkdir()
        shutil.copyfile(CLIENT, new)
        case("long connection survives an application update", again, held)
        held.kill()

        breaking("profile reload", other, wire, lambda: reload(token))
        case("after reload: protected", protected, "reload to protected")
        case("after reload: dedicated entry", once, CLIENT, NAME, AI, node, NAME)

        breaking("network adapter restart", other, wire, lambda: shell(
            "Get-NetAdapter -Physical | Where-Object Status -eq Up | Restart-NetAdapter; Start-Sleep 6"))
        case("after adapter restart: dedicated entry", once, CLIENT, NAME, AI, node, NAME)
        case("after adapter restart: ordinary direct access", online)

        breaking("dedicated adapter disabled", other, wire, lambda: shell("Disable-NetAdapter -Name AI-Guard -Confirm:$false"))
        case("disabled entry noticed", until, lambda: status().get("state") == "waiting", "entry disabled to waiting")
        # The core loses an adapter that someone disabled and does not reopen it by itself.
        shell("Enable-NetAdapter -Name AI-Guard -Confirm:$false")
        case("enabled entry without its core: application offline", offline)
        proc.kill()
        proc.wait(timeout=10)
        proc = core(token)
        case("core restart brings it back", protected, "entry restored to protected")
        case("entry restored: dedicated entry", once, CLIENT, NAME, AI, node, NAME)

        breaking("route policies turned off by something else", other, wire, lambda: [subprocess.run(
            ["netsh", "interface", family, "set", "global", "routepolicies=disabled", "store=active"],
            check=True, timeout=15, capture_output=True) for family in ("ipv4", "ipv6")])
        guard("repair")
        case("repair restores routing", once, CLIENT, NAME, AI, node, NAME)

        node.sock.close()  # the node is unreachable while the core keeps running
        breaking("node outage", other, wire, lambda: None)
        case("node outage: application offline", offline)
        node = Upstream(38657)
        case("node back: dedicated entry", once, CLIENT, NAME, AI, node, NAME)

        def crash():
            proc.kill()
            proc.wait(timeout=10)
        breaking("core crash", other, wire, crash)
        case("no core: application offline", offline)
    finally:
        proc.kill()
        proc.wait(timeout=10)
    again_core = []
    breaking("core start", other, wire, lambda: (again_core.append(core(token)), protected("core start to protected")))
    try:
        case("core back: dedicated entry", once, CLIENT, NAME, AI, node, NAME)
        guard("uninstall")
        case("after removal: shared path", once, CLIENT, NAME, AI, other, NAME)
    finally:
        again_core[0].kill()
        again_core[0].wait(timeout=10)
    # Product removed and core gone: the machine must be exactly as usable as before.
    case("everything removed: ordinary direct access", online)
    left = subprocess.run(["powershell.exe", "-NoProfile", "-Command",
        "Get-NetAdapter | Format-Table Name,Status,ifIndex; Get-NetRoute -DestinationPrefix 0.0.0.0/0,::/0 "
        "-ErrorAction SilentlyContinue | Format-Table InterfaceAlias,NextHop,RouteMetric; "
        "netsh interface ipv4 show global | Select-String -Pattern polic"], capture_output=True, text=True, timeout=30).stdout
    print("\n".join("LEFT " + line for line in left.splitlines() if line.strip()), flush=True)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Network" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    try:
        main()
    finally:
        guard("uninstall", ok=False)
    Steer.finish()
