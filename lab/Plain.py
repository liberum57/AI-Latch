"""One round trip or one refusal, judged at the mock upstreams and not by the client."""
import ipaddress
import select
import subprocess
import time

from Core import ROOT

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


def denied(client, kind):
    # Never accept a timeout at the policy boundary as sufficient evidence:
    # the SOCKS endpoint must remain quiet, and the client must fail.
    with subprocess.Popen([str(ROOT/client), "plain", kind, "4"],
                          stderr=subprocess.DEVNULL) as proc:
        try:
            end = time.monotonic() + 8
            while True:
                left = proc.poll() is not None  # one more second of silence after the client gave up
                if select.select([server, relay], [], [], 1 if left else 0.1)[0]:
                    raise RuntimeError("Unexpectedly reached the upstream")
                if left:
                    break
                if time.monotonic() > end:
                    raise RuntimeError("The client is still waiting")
            if proc.returncode == 0:
                raise RuntimeError("Unexpected success")
        finally:
            if proc.poll() is None:
                proc.kill()
    print("No fallback", client, kind, flush=True)
