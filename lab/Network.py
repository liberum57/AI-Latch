"""The real service beside a core configured like a normal Clash Verge installation:
all routes, strict routing, fake addresses and DNS takeover. Then things break.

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
import sys
import threading
import time

import Common
from Common import ADAPTER, ADDRESS, Wire, case, shell, watched
from Core import ROOT, prepare
import Plain
from Product import APP, CLIENT, CONTROL, INSTALLED, closed, guard, pid, reachable, status, until

NAME = "app.guard-test.example"
# One system plays a client whose core has no local pipe: the rules hold, but its ports stay unknown.
ASKED = sys.getwindowsversion().build >= 26100
PIPE = "external-controller-pipe: \\\\.\\pipe\\verge-mihomo-lab\n" if ASKED else ""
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
            read = lambda n: Plain.exact(peer, n)  # noqa: E731
            read(read(2)[1])
            peer.sendall(b"\x05\x00")
            kind = read(4)[3]
            host = read(read(1)[0]).decode() if kind == 3 else socket.inet_ntop(
                socket.AF_INET if kind == 1 else socket.AF_INET6, read(4 if kind == 1 else 16))
            self.seen.append((host, int.from_bytes(read(2), "big")))
            peer.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            while data := peer.recv(1):
                peer.sendall(data)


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


def breaking(name, wire, action):
    def body():
        with watched(name, wire, lambda n: [str(CLIENT), "talk", NAME if n % 2 else ADDRESS, str(AI)]):
            action()
    case(f"{name}: nothing escapes", body)


def core(token, first=""):
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
{PIPE}secret: "{token}"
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
  device: {ADAPTER}
  stack: mixed
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-hijack: ['any:53']
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
rules:{first}
  - DOMAIN-SUFFIX,guard-test.example,LabNode
  - IP-CIDR,192.0.2.0/24,LabNode,no-resolve
  - MATCH,DIRECT
""", encoding="ascii")
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(ROOT)])


def configure(token, method, path, body):
    conn = http.client.HTTPConnection("127.0.0.1", 38653, timeout=30)
    conn.request(method, path, json.dumps(body),
                 {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    if conn.getresponse().status != 204:
        raise RuntimeError("The core refused the request")
    conn.close()


def protected(what, limit=40):
    until(lambda: status().get("state") == "protected", what, limit)


def online():
    shell("for($i=0;$i -lt 5;$i++){try{Invoke-WebRequest https://github.com -UseBasicParsing -TimeoutSec 4|Out-Null;exit 0}"
          "catch{sleep 1}};exit 1")


def exit_check(online):
    # Call the real entry point, without a test bypass in the product. Never log
    # IPs, location, untrusted remote content or credentials.
    program = r"""
    $ErrorActionPreference='Stop'
    $asm=[Reflection.Assembly]::LoadFile((Resolve-Path 'AI-Latch.exe').Path)
    $check=$asm.GetType('ExitCheck').GetMethod('Run')
    $timer=New-Object Threading.CancellationTokenSource
    $timer.CancelAfter(12000)
    try {
        $where=$check.Invoke($null,@(0,$timer.Token,$null))  # no partial results
        if(!$where.Address -or !$where.Country){exit 3}
        Write-Output 'OK'
    } catch {
        Write-Output ($_.Exception.GetBaseException().GetType().Name)
    }
    """
    result = shell(program)
    if online and result.startswith("OK"):
        print("EXIT", result.replace("\n", " "), flush=True)
        return
    Common.expect(result, "OK" if online else "InvalidOperationException")


def main():
    wire = Wire()
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    case("control: a direct attempt is visible on the physical adapter", wire.expect, CLIENT, True)
    node = Upstream(38657)
    token = secrets.token_hex(24)
    proc = core(token)  # the proxy is already running when the product arrives

    def crash():
        proc.kill()
        proc.wait(timeout=10)

    def tun(on):
        configure(token, "PATCH", "/configs", {"tun": {"enable": on}})

    try:
        until(lambda: shell(f"(Get-NetAdapter -Name {ADAPTER} -ErrorAction SilentlyContinue).Status") == "Up", "adapter", 40)
        guard("install")
        case("installed beside a running core", protected, "install to protected")
        case("a core without a pipe is told apart", until,
             lambda: (status().get("controller"), status().get("observed")) == (ASKED, ASKED), "pipe or none", 20)
        case("name resolved to a fake address keeps its name", once, CLIENT, NAME, AI, node, NAME)
        case("address through the proxy", once, CLIENT, ADDRESS, AI, node, ADDRESS)
        case("ordinary program through the proxy", once, CONTROL, NAME, ORDINARY, node, NAME)
        case("ordinary direct access works", online)
        if os.getenv("GUARD_EXIT_SMOKE") == "true":
            # A single opt-in external check through the hosted machine's TUN.
            case("exit probe with hosted TUN, location parsed", exit_check, True)
        case("control: the observer works beside the full takeover", wire.expect, CONTROL, True, "tcp-bound")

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

        breaking("profile reload", wire,
                 lambda: configure(token, "PUT", "/configs?force=true", {"path": "", "payload": ""}))
        case("after reload: protected", protected, "reload to protected")
        case("after reload: proxy", once, CLIENT, NAME, AI, node, NAME)

        breaking("network adapter restart", wire, lambda: shell(
            "Get-NetAdapter -Physical | Where-Object Status -eq Up | Restart-NetAdapter; Start-Sleep 6"))
        case("after adapter restart: proxy", once, CLIENT, NAME, AI, node, NAME)
        case("after adapter restart: ordinary direct access", online)

        breaking("Tun Mode switched off", wire, lambda: tun(False))
        case("Tun Mode off noticed", until, lambda: status().get("state") == "waiting", "Tun Mode off to waiting")
        case("Tun Mode off: application offline", offline)
        if ASKED:
            case("Tun Mode off: local proxy closed to protected apps", closed, CLIENT, 38650)
        case("Tun Mode off: ordinary local proxy access", reachable, CONTROL, 38650)
        case("no TUN: exit probe refuses to start", exit_check, False)
        case("Tun Mode off: ordinary direct access", online)
        breaking("Tun Mode switched on", wire, lambda: tun(True))
        case("Tun Mode on noticed", protected, "Tun Mode on to protected")
        case("Tun Mode on: proxy", once, CLIENT, NAME, AI, node, NAME)
        case("Tun Mode on: local proxy available again", reachable, CLIENT, 38650)

        breaking("proxy adapter disabled", wire, lambda: shell(f"Disable-NetAdapter -Name {ADAPTER} -Confirm:$false"))
        case("disabled adapter noticed", until, lambda: status().get("state") == "waiting", "adapter disabled to waiting")
        case("disabled adapter: application offline", offline)
        # The core loses an adapter that someone disabled and does not reopen it by itself.
        shell(f"Enable-NetAdapter -Name {ADAPTER} -Confirm:$false")
        crash()
        proc = core(token)
        case("core restart brings it back", protected, "core restart to protected")
        case("adapter restored: proxy", once, CLIENT, NAME, AI, node, NAME)

        node.sock.close()  # the node is unreachable while the core keeps running
        breaking("node outage", wire, lambda: None)
        case("node outage: application offline", offline)
        node = Upstream(38657)
        case("node back: proxy", once, CLIENT, NAME, AI, node, NAME)

        breaking("core crash", wire, crash)
        case("no core: application offline", offline)

        def start():
            nonlocal proc
            proc = core(token)
            protected("core start to protected")
        breaking("core start", wire, start)
        case("core back: proxy", once, CLIENT, NAME, AI, node, NAME)
        guard("uninstall")
        case("after removal: Clash works as before", once, CLIENT, NAME, AI, node, NAME)
    finally:
        crash()
    # Product removed and core gone: the machine must be exactly as usable as before.
    case("everything removed: ordinary direct access", online)
    case("everything removed: the application connects directly again", wire.expect, CLIENT, True)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Network" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    try:
        main()
    finally:
        guard("uninstall", ok=False)
    Common.finish()
