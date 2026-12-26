"""No default routes. Only hosted disposable Windows runners and documentation prefixes."""
import ipaddress
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import subprocess
import time

import Core
from Core import prepare, ROOT, ingress, switch, policy

CLIENT = "GuardTestClient.exe"
UP = ("127.0.0.1", 38657)


def exact(s, count):
    data = b""
    while len(data) < count:
        part = s.recv(count - len(data))
        if not part:
            raise RuntimeError("Short SOCKS frame")
        data += part
    return data


def check(client, family, kind, ordinary=False):
    endpoint = other if ordinary else server
    ip = ipaddress.ip_address("192.0.2.42" if family == "4" else "2001:db8:42::42")
    addr = bytes([1 if family == "4" else 4]) + ip.packed + (38659).to_bytes(2, "big")
    with subprocess.Popen([str(ROOT/client), "plain", kind, family]) as p:
        try:
            with endpoint.accept()[0] as peer:
                peer.settimeout(6)
                if exact(peer, 1) != b"\x05":
                    raise RuntimeError("Not SOCKS5")
                exact(peer, exact(peer, 1)[0])
                peer.sendall(b"\x05\x00")
                head = exact(peer, 4)
                address = exact(peer, {1: 4, 4: 16}[head[3]] + 2)
                peer.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + endpoint.getsockname()[1].to_bytes(2, "big"))
                if kind == "tcp":
                    if head[:3] != b"\x05\x01\x00" or head[3:] + address != addr or exact(peer, 1) != b"G":
                        raise RuntimeError("Wrong tunnel target or payload")
                    peer.sendall(b"R")
                else:
                    channel = other_udp if ordinary else relay
                    packet, sender = channel.recvfrom(512)
                    if head[:3] != b"\x05\x03\x00" or packet != b"\0\0\0" + addr + b"G":
                        raise RuntimeError("Wrong UDP target or payload")
                    channel.sendto(packet[:-1] + b"R", sender)
                if p.wait(timeout=8):
                    raise RuntimeError("Client did not receive reply")
                print("Round trip", client, kind, family, "ordinary" if ordinary else "pinned", flush=True)
        finally:
            if p.poll() is None:
                p.kill()


def adapter(name):
    command = """$n=Get-NetAdapter -Name GuardLabTun -ErrorAction SilentlyContinue
if ($n -and $n.Status -eq 'Up') {
  $a=Get-NetIPAddress -InterfaceIndex $n.ifIndex | Where-Object AddressState -eq Preferred
  if ($a.IPAddress -contains '192.0.2.1' -and $a.IPAddress -contains '2001:db8:42::1') {
    $prefix=(Get-NetRoute -InterfaceIndex $n.ifIndex).DestinationPrefix
    if ($prefix -contains '192.0.2.0/24' -and $prefix -contains '2001:db8:42::/64' -and
        $prefix -notcontains '0.0.0.0/0' -and $prefix -notcontains '::/0') { $n.ifIndex }
  }
}"""
    for _ in range(8):
        value = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", command.replace("GuardLabTun",name)], timeout=15).strip()
        if value.isdigit():
            return int(value)
        time.sleep(1)
    raise RuntimeError("Scoped TUN not ready")


def denied(client, kind):
    # Never accept a timeout at the policy boundary as sufficient evidence:
    # both SOCKS endpoints must remain quiet, and the client must fail.
    with subprocess.Popen([str(ROOT/client), "plain", kind, "4"],
                          stderr=subprocess.DEVNULL) as proc:
        try:
            hit = select.select([server, other, relay, other_udp], [], [], 6)[0]
            if hit:
                raise RuntimeError("Unexpected fallback reached an upstream: " +
                                   ("shared" if hit[0] in (other, other_udp) else "dedicated"))
            if proc.wait(timeout=8) == 0:
                raise RuntimeError("Unexpected success")
        finally:
            if proc.poll() is None:
                proc.kill()
    print("No fallback", client, kind, flush=True)


def direct_failure(token):
    # Observe the real DIRECT dial at an independent local sink, before and after
    # locking the lab core. No external IP or physical adapter is used.
    target = ("127.0.0.2", 38659)
    with socket.create_server(target) as sink:
        Core.listeners = {target: sink}
        switch(token, "direct")
        Core.probe(target, target)
        switch(token, "rule")
        policy("local-only")
        check(CLIENT, "4", "tcp")
        check("Control.exe", "4", "tcp", ordinary=True)
        switch(token, "direct")
        Core.probe(target, None)
        denied(CLIENT, "tcp")
        denied("Control.exe", "udp")
        switch(token, "rule")
        check(CLIENT, "6", "udp")
        check("Control.exe", "6", "udp", ordinary=True)
        print("Direct egress blocked; ordinary traffic also affected until Rule returned", flush=True)


def experiment(selective, unavailable=False):
    pin = "" if selective else "proxy: LabNode"
    rules = ("PROCESS-NAME,GuardTestClient.exe,PrivateIngress\n  - PROCESS-NAME,Control.exe,OtherNode"
             if selective else "MATCH,REJECT")
    port = 38656 if unavailable else 38654
    name = "GuardLabApp" if selective else "GuardLabTun"
    if unavailable:
        name = "GuardLabOff"
    token = secrets.token_hex(24)
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
find-process-mode: always
ipv6: true
log-level: info
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
  - {{name: OtherNode, type: socks5, server: 127.0.0.1, port: 38658, udp: true}}
  - {{name: PrivateIngress, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}
listeners:
  - {{name: GuardEntry, type: mixed, listen: 127.0.0.1, port: 38654, proxy: LabNode}}
  - name: GuardPlain
    type: tun
    device: {name}
    {pin}
    stack: gvisor
    dns-mode: disabled
    auto-route: false
    auto-detect-interface: false
    inet4-address: [192.0.2.1/24]
    inet6-address: ['2001:db8:42::1/64']
rules:
  - {rules}
  - MATCH,REJECT
""", encoding="ascii")
    policy("hold")
    subprocess.run([str(ROOT/CLIENT), "block"], check=True, timeout=10)
    with subprocess.Popen([str(ROOT/"GuardLabCore.exe"), "-d", str(ROOT)]) as proc:
        try:
            index = adapter(name)
            if selective and not unavailable:
                subprocess.run([str(ROOT/"Policy.exe"), str(index), "none", "abort-activation"], check=True)
                subprocess.run([str(ROOT/CLIENT), "block"], check=True, timeout=10)
                denied(CLIENT, "tcp")
                print("Aborted partial activation left persistent hold in place", flush=True)
            subprocess.run([str(ROOT/"Policy.exe"), str(index), "none", "activate"], check=True)
            ingress(CLIENT, "block")
            ingress("Control.exe", "pass")
            Path("future").mkdir(exist_ok=True)
            future = "future/" + CLIENT
            shutil.copyfile(CLIENT, future)
            if unavailable:
                print("Unavailable dedicated ingress", flush=True)
                denied(CLIENT, "tcp")
                denied(future, "udp")
                check("Control.exe", "4", "tcp", ordinary=True)
            elif selective:
                print("Per-process routing on identical destinations", flush=True)
                for family in ("4", "6"):
                    for kind in ("tcp", "udp"):
                        check(CLIENT, family, kind)
                        check("Control.exe", family, kind, ordinary=True)
                        check(future, family, kind)
                shutil.copyfile(CLIENT, "Unknown.exe")
                denied("Unknown.exe", "tcp")
                direct_failure(token)
            else:
                # Document the collateral routing inherent in a destination-only tunnel.
                check("Control.exe", "4", "tcp")
            for mode, client in ([] if selective else [("rule", CLIENT), ("direct", future)]):
                switch(token, mode)
                print("Transparent mode", mode, flush=True)
                for family in ("4", "6"):
                    for kind in ("tcp", "udp"):
                        check(client, family, kind)
        finally:
            if proc.poll() is None:
                proc.terminate()
    # While the TUN is gone, check fallback denial on loopback only.
    for client, expected in [(CLIENT, "block"), (future, "block"), ("Control.exe", "pass")]:
        subprocess.run([str(ROOT/client), expected], check=True, timeout=10)
    policy("cleanup")
    subprocess.run([str(ROOT/CLIENT), "pass"], check=True, timeout=10)
    print("TUN exit and cleanup verified", flush=True)


def split(profile):
    # Three copies with the same basename: two explicit paths, one unknown.
    runtimes = []
    for folder_name in ("AI Suite", "Other Suite", "AI Suite Copy"):
        path = ROOT/folder_name/"SharedRuntime.exe"
        path.parent.mkdir(exist_ok=True)
        shutil.copyfile(CLIENT, path)
        runtimes.append(path)
    planned = subprocess.check_output([str(ROOT/"Paths.exe")], encoding="utf-8").rstrip()
    # Only this child gets the Go runtime settings. Keep the back end unchanged.
    env = os.environ.copy()
    name = "GuardLabFront"
    if profile in ("lean", "system"):
        name = "GuardLabLean" if profile == "lean" else "GuardLabSys"
        env.update(GOMAXPROCS="2", GOMEMLIMIT="24MiB", GOGC="50")
    # Only the isolated front end is egress-restricted. The shared back end
    # owns the two listeners. No control port on the front end.
    token = secrets.token_hex(24)
    folder = ROOT/"backend"
    folder.mkdir(exist_ok=True)
    backend = folder/"SharedTest.exe"
    shutil.copyfile("GuardLabCore.exe", backend)
    (folder/"config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
ipv6: true
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
  - {{name: OtherNode, type: socks5, server: 127.0.0.1, port: 38658, udp: true}}
listeners:
  - {{name: GuardEntry, type: mixed, listen: 127.0.0.1, port: 38654, proxy: LabNode}}
rules:
  - MATCH,OtherNode
""", encoding="ascii")
    Path("config.yaml").write_text("""mode: rule
find-process-mode: strict
ipv6: true
proxies:
  - {name: Private, type: socks5, server: 127.0.0.1, port: 38654, udp: true}
  - {name: Ordinary, type: socks5, server: 127.0.0.1, port: 38650, udp: true}
listeners:
  - name: Front
    type: tun
    device: GuardLabFront
    stack: gvisor
    dns-mode: disabled
    auto-route: false
    auto-detect-interface: false
    inet4-address: [192.0.2.1/24]
    inet6-address: ['2001:db8:42::1/64']
rules:
AI_RUNTIME
  - 'PROCESS-PATH,OTHER_RUNTIME,Ordinary'
  - PROCESS-NAME,GuardTestClient.exe,Private
  - PROCESS-NAME,Control.exe,Ordinary
  - MATCH,REJECT
""".replace("stack: gvisor", "stack: system" if profile=="system" else "stack: gvisor")
        .replace("GuardLabFront", name).replace("AI_RUNTIME", planned)
        .replace("OTHER_RUNTIME", str(runtimes[1]).replace("'", "''")), encoding="utf-8")
    policy("hold")
    policy("local-only")
    with subprocess.Popen([str(backend), "-d", str(folder)]) as shared:
        try:
            with subprocess.Popen([str(ROOT/"GuardLabCore.exe"), "-d", str(ROOT)], env=env) as front:
                try:
                    index = adapter(name)
                    switch(token, "rule")
                    subprocess.run([str(ROOT/"Policy.exe"), str(index), "none", "activate"], check=True)
                    ingress(CLIENT, "block")
                    check("Control.exe", "4", "tcp", ordinary=True)
                    check(CLIENT, "4", "tcp")
                    for kind in ("tcp","udp"):
                        check(runtimes[0].relative_to(ROOT), "4", kind)
                        check(runtimes[1].relative_to(ROOT), "4", kind, ordinary=True)
                    denied(runtimes[2].relative_to(ROOT), "tcp")
                    target = ("127.0.0.2", 38659)
                    with socket.create_server(target) as sink:
                        Core.listeners = {target: sink}
                        switch(token, "direct")
                        Core.probe(target, target)
                        for family in ("4", "6"):
                            for kind in ("tcp", "udp"):
                                check("future/"+CLIENT, family, kind)
                        Core.probe(target, target)
                        switch(token, "rule")
                    check("Control.exe", "6", "udp", ordinary=True)
                    subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                    "-File", str(Path(__file__).with_name("Sample.ps1")),
                                    str(front.pid), profile], check=True, timeout=40)
                    shared.terminate()
                    shared.wait(timeout=6)
                    denied(CLIENT, "tcp")
                    print("Shared core exit failed closed", flush=True)
                finally:
                    if front.poll() is None:
                        front.terminate()
        finally:
            if shared.poll() is None:
                shared.terminate()
    subprocess.run([str(ROOT/CLIENT), "block"], check=True, timeout=10)
    policy("cleanup")


if __name__ == "__main__":
    if os.environ.get("GUARD_PLAIN_LAB") != "1":
        raise SystemExit("Only for disposable CI")
    prepare()
    with socket.create_server(UP) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        server.settimeout(10)
        relay.bind(UP)
        relay.settimeout(6)
        with socket.create_server(("127.0.0.1", 38658)) as other, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other_udp:
            other_udp.bind(other.getsockname())
            other.settimeout(10)
            other_udp.settimeout(6)
            experiment(False)
            experiment(True)
            experiment(True, unavailable=True)
            split("baseline")
            split("lean")
            split("system")
