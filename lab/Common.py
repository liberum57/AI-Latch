"""Shared parts of the labs: a core like Clash Verge runs it, local mock upstreams, and an
observer on the physical adapter. Hosted disposable Windows machines and documentation
prefixes only. Every case is reported before the job fails.
"""
import contextlib
import os
import select
import socket
import subprocess
import threading
import time
from pathlib import Path

import Plain
from Core import ROOT

ADAPTER, ADDRESS = "Mihomo", "192.0.2.42"
results = []


def case(name, call, *args, **kw):
    try:
        call(*args, **kw)
        state = "ok"
    except Exception as error:  # noqa: BLE001 - collect the whole matrix
        state = f"FAILED {type(error).__name__}: {error}"
    print("CASE", name, state, flush=True)
    results.append((name, state))


def finish():
    print("\n".join(f"SUMMARY {name}: {state}" for name, state in results), flush=True)
    if not results or any(state != "ok" for _, state in results):
        raise SystemExit(1)


def shell(script):
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command", script], check=True, timeout=30,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def rules(action="count"):
    """Filters of the product as Windows sees them, not as the product reports them."""
    # Deleting one by one competes with the service, which restores them meanwhile.
    begun = time.monotonic()
    count = int(subprocess.check_output([str(ROOT / "Rules.exe"), action], timeout=90 if action == "drop" else 15, text=True))
    if action == "drop":
        print(f"TIMING dropped {count} in {time.monotonic()-begun:.2f} s", flush=True)
    return count


def expect(value, wanted):
    if value != wanted:
        raise RuntimeError(f"{value}, expected {wanted}")


class Wire:
    """Sees packets on the physical adapter itself, below every routing decision."""
    def __init__(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("168.63.129.16", 53))
            self.address = probe.getsockname()[0]
        self.count, self.sock = 0, self.open()
        threading.Thread(target=self.loop, daemon=True).start()

    def open(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            sock.bind((self.address, 0))
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(0.2)
        except OSError:
            sock.close()
            raise
        return sock

    def loop(self):
        target, opened = socket.inet_aton(ADDRESS), time.monotonic()
        while True:
            with contextlib.suppress(OSError):
                self.count += self.sock.recv(65535)[16:20] == target
            # A restarted adapter leaves the socket silent instead of failing, so renew it.
            if time.monotonic() - opened > 1:
                with contextlib.suppress(OSError):
                    old, self.sock, opened = self.sock, self.open(), time.monotonic()
                    with contextlib.suppress(OSError), old:  # both see the overlap; count what is still unread
                        old.setblocking(False)
                        while time.monotonic() - opened < 0.5:
                            self.count += old.recv(65535)[16:20] == target

    def expect(self, exe, seen, kind="tcp"):
        """Does this program reach the physical adapter? The positive runs keep the observer honest."""
        before = self.count
        proc = subprocess.Popen([str(exe), "plain", kind, "4"], stdout=subprocess.DEVNULL)
        end = time.monotonic() + 4
        while time.monotonic() < end and self.count == before:
            time.sleep(0.05)
        proc.kill()
        proc.wait(timeout=5)
        expect(self.count > before, seen)


@contextlib.contextmanager
def watched(name, wire, command):
    """Three clients keep connecting while something breaks."""
    stop, tries, before = threading.Event(), [], wire.count

    def push():
        while not stop.is_set():
            proc = subprocess.Popen(command(len(tries)), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.communicate(timeout=1)
            proc.kill()
            tries.append(1)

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
    print(f"LEAK {name}: attempts {len(tries)}, physical packets {wire.count - before}", flush=True)
    if wire.count != before or not tries:
        raise RuntimeError("Protected traffic escaped")
    wire.expect(ROOT / "Control.exe", True, "tcp-bound")  # zero only counts if the observer can see


def drain(seconds=1.5):
    """The core retries a refused upstream. Absorb what belongs to an earlier probe."""
    quiet = time.monotonic() + seconds
    while time.monotonic() < quiet:
        for sock in select.select([Plain.server, Plain.relay], [], [], 0.3)[0]:
            if sock is Plain.relay:
                with contextlib.suppress(ConnectionError):  # reset by a client that has left
                    sock.recvfrom(2048)
            else:
                sock.accept()[0].close()


def denied(wire, client, kind="tcp"):
    drain()  # leftovers of earlier probes are not evidence about this one
    before = wire.count
    Plain.denied(client, kind)
    expect(wire.count, before)


@contextlib.contextmanager
def upstreams():
    with socket.create_server(Plain.UP) as Plain.server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as Plain.relay:
        Plain.relay.bind(Plain.UP)
        for item in (Plain.server, Plain.relay):
            item.settimeout(4)
        yield


def core(token):
    """Takes over the test prefixes only, so the machine itself stays online."""
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
external-controller-pipe: \\\\.\\pipe\\mihomo-lab
secret: "{token}"
mode: rule
ipv6: true
log-level: info
dns: {{enable: false}}
tun:
  enable: true
  device: {ADAPTER}
  stack: mixed
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  route-address: [192.0.2.0/24, '2001:db8:42::/64']
  inet4-address: [198.18.0.1/30]
  inet6-address: ['fdfe:dcba:9876::1/126']
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
rules:
  - MATCH,LabNode
""", encoding="ascii")
    # Hosted machines have no public IPv6, and the core would then leave it out.
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(ROOT)],
                            env={**os.environ, "SKIP_SYSTEM_IPV6_CHECK": "1"})
