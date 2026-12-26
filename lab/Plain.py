"""No default routes. Only hosted disposable Windows runners and documentation prefixes."""
import ipaddress
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time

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


def check(client, family, kind):
    ip = ipaddress.ip_address("192.0.2.42" if family == "4" else "2001:db8:42::42")
    addr = bytes([1 if family == "4" else 4]) + ip.packed + (38659).to_bytes(2, "big")
    with subprocess.Popen([str(ROOT/client), "plain", kind, family]) as p:
        try:
            with server.accept()[0] as peer:
                peer.settimeout(6)
                if exact(peer, 1) != b"\x05":
                    raise RuntimeError("Not SOCKS5")
                exact(peer, exact(peer, 1)[0])
                peer.sendall(b"\x05\x00")
                head = exact(peer, 4)
                address = exact(peer, {1: 4, 4: 16}[head[3]] + 2)
                peer.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + UP[1].to_bytes(2, "big"))
                if kind == "tcp":
                    if head[:3] != b"\x05\x01\x00" or head[3:] + address != addr or exact(peer, 1) != b"G":
                        raise RuntimeError("Wrong tunnel target or payload")
                    peer.sendall(b"R")
                else:
                    packet, sender = relay.recvfrom(512)
                    if head[:3] != b"\x05\x03\x00" or packet != b"\0\0\0" + addr + b"G":
                        raise RuntimeError("Wrong UDP target or payload")
                    relay.sendto(packet[:-1] + b"R", sender)
                if p.wait(timeout=8):
                    raise RuntimeError("Client did not receive reply")
                print("Round trip", client, kind, family, flush=True)
        finally:
            if p.poll() is None:
                p.kill()


def adapter():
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
        value = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", command], timeout=15).strip()
        if value.isdigit():
            return int(value)
        time.sleep(1)
    raise RuntimeError("Scoped TUN not ready")


def experiment():
    token = secrets.token_hex(24)
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
ipv6: true
log-level: info
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
listeners:
  - name: GuardPlain
    type: tun
    device: GuardLabTun
    proxy: LabNode
    stack: gvisor
    dns-mode: disabled
    auto-route: false
    auto-detect-interface: false
    inet4-address: [192.0.2.1/24]
    inet6-address: ['2001:db8:42::1/64']
rules:
  - MATCH,REJECT
""", encoding="ascii")
    with subprocess.Popen([str(ROOT/"GuardLabCore.exe"), "-d", str(ROOT)]) as proc:
        try:
            index = adapter()
            subprocess.run([str(ROOT/"Policy.exe"), str(index), "none", "tunnel"], check=True)
            ingress(CLIENT, "block")
            ingress("Control.exe", "pass")
            Path("future").mkdir()
            future = "future/" + CLIENT
            shutil.copyfile(CLIENT, future)
            for mode, client in [("rule", CLIENT), ("direct", future)]:
                switch(token, mode)
                print("Transparent mode", mode, flush=True)
                for family in ("4", "6"):
                    for kind in ("tcp", "udp"):
                        check(client, family, kind)
        finally:
            if proc.poll() is None:
                proc.terminate()
    policy("cleanup")


if __name__ == "__main__":
    if os.environ.get("GUARD_PLAIN_LAB") != "1":
        raise SystemExit("Only for disposable CI")
    prepare()
    with socket.create_server(UP) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        server.settimeout(10)
        relay.bind(UP)
        relay.settimeout(6)
        experiment()
