"""One shared core, two TUN entries. Only the selected application directory is steered.

Hosted disposable Windows runners and documentation prefixes only. Every case is
reported before the job fails, because the point is to learn how Windows behaves.
"""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import subprocess
import time

import Core
import Plain
from Core import ROOT, prepare, switch

results = []


def attempt(name, call, *args, **kw):
    try:
        call(*args, **kw)
        state = "ok"
    except Exception as error:  # noqa: BLE001 - collect the whole matrix
        state = f"FAILED {type(error).__name__}: {error}"
    print("CASE", name, state, flush=True)
    return state


def case(name, call, *args, **kw):
    results.append((name, attempt(name, call, *args, **kw)))


def steer(*args):
    subprocess.run([str(ROOT / "Steer.exe"), *map(str, args)], check=True, timeout=15)


def run(exe, *args):
    subprocess.run([str(exe), *args], check=True, timeout=15)


def index(name):
    script = f"(Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue | Where-Object Status -eq Up).ifIndex"
    for _ in range(20):
        out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", script],
                             capture_output=True, timeout=20).stdout.strip()
        if out.isdigit():
            time.sleep(3)  # duplicate address detection
            return int(out)
        time.sleep(1)
    raise RuntimeError("Missing adapter " + name)


def shell(script):
    subprocess.run(["powershell.exe", "-NoProfile", "-Command", script], check=True, timeout=30)


def connections(token):
    conn = http.client.HTTPConnection("127.0.0.1", 38653, timeout=4)
    try:
        conn.request("GET", "/connections", headers={"Authorization": "Bearer " + token})
        return json.load(conn.getresponse())["connections"] or []
    finally:
        conn.close()


def received():
    out = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command",
        "Get-NetAdapterStatistics -Name LabMain,LabGuard | ForEach-Object { $_.Name + ' ' + $_.SentUnicastPackets }"],
        timeout=20, text=True)
    return {line.split()[0]: int(line.split()[1] or 0) for line in out.splitlines() if len(line.split()) == 2}


def explore(app, client, guard, token):
    """No fence: observe which upstream receives the flow under each setting."""
    exact = ROOT / client
    entry_routes(guard)
    # Off by default. Windows then accepts connection policies but silently ignores them.
    for family in ("ipv4", "ipv6"):
        subprocess.run(["netsh", "interface", family, "set", "global", "routepolicies=enabled", "store=active"],
                       check=True, timeout=15)
    found = None
    for how in ("control", "if", "strong"):
        if how == "strong":
            isolate(guard)
        if how != "control":
            steer("steer", app, guard)
        where, seen, before = "nowhere", None, received()
        with subprocess.Popen([str(exact), "plain", "tcp", "4"]) as proc:
            hit = select.select([Plain.server, Plain.other], [], [], 3)[0]
            if hit:
                where = "dedicated entry" if hit[0] is Plain.server else "shared path"
                with hit[0].accept()[0] as peer:
                    # Finish the upstream handshake, otherwise the core lists nothing.
                    peer.settimeout(3)
                    peer.recv(64)
                    peer.sendall(b"\x05\x00")
                    peer.recv(64)
                    peer.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                    peer.recv(8)
                    seen = [(c["metadata"].get("inboundName"), c["metadata"].get("type"),
                             c["metadata"]["sourceIP"], c["chains"], c.get("rule")) for c in connections(token)]
            proc.kill()
        drain()
        after = received()
        seen = seen, {name: after[name] - before[name] for name in after}
        print("DIAG", how, "->", where, seen, flush=True)
        steer("cleanup-steer", "-", 0)
        found = how if where == "dedicated entry" and not found else found
    if found != "strong":
        raise RuntimeError(f"Unexpected host model behaviour: {found}")


def isolate(guard):
    shell(f"Set-NetIPInterface -InterfaceIndex {guard} -WeakHostSend Disabled -WeakHostReceive Disabled "
          "-Forwarding Disabled -PolicyStore ActiveStore")


def entry_routes(guard):
    for prefix in ("0.0.0.0/0", "::/0"):
        shell(f"New-NetRoute -InterfaceIndex {guard} -DestinationPrefix '{prefix}' "
              "-RouteMetric 9000 -PolicyStore ActiveStore | Out-Null")


def prepare_v6(shared=None):
    # Hosted runners have no IPv6 uplink, so the shared test prefix is added by hand.
    shared = shared or index("LabMain")
    shell(f"if (-not (Get-NetRoute -InterfaceIndex {shared} -DestinationPrefix '2001:db8:42::/64' "
          f"-ErrorAction SilentlyContinue)) {{ New-NetRoute -InterfaceIndex {shared} -DestinationPrefix "
          "'2001:db8:42::/64' -PolicyStore ActiveStore | Out-Null }")


def drain(seconds=1.5):
    """The core retries a refused upstream. Absorb what belongs to an earlier probe."""
    quiet = time.monotonic() + seconds
    while time.monotonic() < quiet:
        for sock in select.select([Plain.server, Plain.other, Plain.relay, Plain.other_udp], [], [], 0.3)[0]:
            if sock.type == socket.SOCK_DGRAM:
                with contextlib.suppress(ConnectionError):  # reset by a client that has left
                    sock.recvfrom(2048)
            else:
                sock.accept()[0].close()


def denied(*args):
    drain()  # leftovers of earlier probes are not evidence about this one
    Plain.denied(*args)


@contextlib.contextmanager
def upstreams():
    with (socket.create_server(Plain.UP) as Plain.server, socket.create_server(("127.0.0.1", 38658)) as Plain.other,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as Plain.relay,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as Plain.other_udp):
        Plain.relay.bind(Plain.UP)
        Plain.other_udp.bind(Plain.other.getsockname())
        for item in (Plain.server, Plain.other, Plain.relay, Plain.other_udp):
            item.settimeout(4)
        yield


def finish():
    print("\n".join(f"SUMMARY {name}: {state}" for name, state in results), flush=True)
    if not results or any(state != "ok" for _, state in results):
        raise SystemExit(1)


def core(token, device="LabGuard", program="GuardLabCore.exe", address="198.19.255.1"):
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
ipv6: true
log-level: info
dns: {{enable: false}}
tun:
  enable: true
  device: LabMain
  stack: mixed
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  route-address: [192.0.2.0/24, '2001:db8:42::/64']
  inet4-address: [198.18.0.1/30]
  inet6-address: ['fdfe:dcba:9876::1/126']
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
  - {{name: OtherNode, type: socks5, server: 127.0.0.1, port: 38658, udp: true}}
listeners:
  - name: GuardEntry
    type: tun
    device: {device}
    stack: gvisor
    proxy: LabNode
    auto-route: false
    auto-detect-interface: false
    inet4-address: [{address}/30]
    inet6-address: ['fdfe:dcba:9877::1/126']
rules:
  - MATCH,OtherNode
""", encoding="ascii")
    return subprocess.Popen([str(ROOT / program), "-d", str(ROOT)])


def main():
    app = ROOT / "AI App"
    first = app / "app-1.0" / "GuardTestClient.exe"
    helper = app / "app-2.0-new-longer-directory" / "resources" / "brand-new-helper-process.exe"
    similar = ROOT / "AI App 2" / "GuardTestClient.exe"
    control = ROOT / "Control.exe"
    for path in (first, similar):
        path.parent.mkdir(parents=True)
        shutil.copyfile("GuardTestClient.exe", path)
    rel = [str(p.relative_to(ROOT)) for p in (first, helper, similar)]

    # Directory range: the second version and its helper do not exist yet.
    steer("deny", app, 0)
    helper.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", helper)
    case("range covers existing image", run, first, "block")
    case("range covers unseen version and helper name", run, helper, "block")
    case("range excludes sibling directory", run, similar, "pass")
    case("range excludes ordinary program", run, control, "pass")
    steer("cleanup", "-", 0)
    case("cleanup restores", run, first, "pass")

    token = secrets.token_hex(24)
    proc = core(token)
    try:
        guard = index("LabGuard")
        shared = index("LabMain")
        prepare_v6(shared)
        for name in (rel[0], "Control.exe"):
            case(f"before steering {name} uses shared path", Plain.check, name, "4", "tcp", ordinary=True)
        explore(app, rel[0], guard, token)
        steer("fence", app, guard)
        case("fence alone denies the shared path", denied, rel[0], "tcp")
        steer("steer", app, guard)
        for mode in ("rule", "direct"):
            switch(token, mode)
            for family in ("4", "6"):
                for kind in ("tcp", "udp", "udpto"):
                    case(f"{mode} {kind} v{family} steered", Plain.check, rel[0], family, kind)
            case(f"{mode} unseen helper steered", Plain.check, rel[1], "4", "tcp")
            if mode == "rule":
                for kind in ("tcp", "udp"):
                    case(f"{kind} ordinary untouched", Plain.check, "Control.exe", "4", kind, ordinary=True)
                case("sibling untouched", Plain.check, rel[2], "4", "tcp", ordinary=True)
        switch(token, "rule")
        case("loopback still works for the application", run, first, "pass")
        case("socket bound to the physical address is denied", denied, rel[0], "tcp-bound")
        case("datagram bound to the physical address is denied", denied, rel[0], "udp-bound")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    case("core exit fails closed tcp", denied, rel[0], "tcp")
    case("core exit fails closed udp", denied, rel[1], "udp")
    case("ordinary loopback after core exit", run, control, "pass")
    proc = core(token)
    try:
        again = index("LabGuard")
        print("Interface index", guard, "then", again, flush=True)
        case("a restarted core stays fenced until prepared", denied, rel[0], "tcp")
        isolate(again)
        entry_routes(again)
        case("persistent steering survives a core restart", Plain.check, rel[0], "4", "tcp")
        steer("cleanup", "-", 0)
        drain()
        case("after cleanup the shared path returns", Plain.check, rel[0], "4", "tcp", ordinary=True)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Steer":
        raise SystemExit("Only for disposable CI")
    prepare()
    with upstreams():
        try:
            main()
        finally:
            steer("cleanup", "-", 0)
    finish()
