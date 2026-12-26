"""Install the real service on a disposable hosted machine and break things around it.

The product contains no test binding. A synthetic client simply sits where a real
application would be installed. Upstreams are local mocks and targets are
documentation prefixes, so nothing reaches a public address.
"""
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import threading
import time

import Core
import Plain
import Steer
from Core import ROOT, prepare, switch
from Steer import case, results

INSTALLED = Path(os.environ["ProgramFiles"]) / "AITunGuard"
APP = Path(os.environ["LOCALAPPDATA"]) / "Google" / "Gemini"
CLIENT = APP / "app-1.0" / "GuardTestClient.exe"
LATER = APP / "app-2.0.0-beta" / "resources" / "renamed background helper.exe"


def guard(*args, ok=True, program=None):
    done = subprocess.run([str(program or ROOT / "AITunGuard.exe"), *args], capture_output=True, text=True, timeout=60)
    print("GUARD", *args, done.returncode, (done.stdout + done.stderr).strip(), flush=True)
    if ok and done.returncode:
        raise RuntimeError("Command failed: " + " ".join(args))


def status():
    try:
        return json.loads((INSTALLED / "status.json").read_text("utf8"))
    except (OSError, ValueError):
        return {}


def until(check, what, limit=25):
    start = time.monotonic()
    while time.monotonic() - start < limit:
        if check():
            print(f"TIMING {what} {time.monotonic() - start:.2f} s", flush=True)
            return
        time.sleep(0.05)
    raise RuntimeError(f"Timeout: {what} {status()}")


def pid():
    out = subprocess.check_output(["sc.exe", "queryex", "AITunGuard"], text=True, timeout=10)
    return next(int(line.split(":")[1]) for line in out.splitlines() if "PID" in line)


def loopback(exe, port, allowed):
    code = subprocess.run([str(exe), "reach", str(port)], timeout=10).returncode
    if code != (0 if allowed else 1):
        raise RuntimeError(f"Loopback port {port} returned {code}")


class Leak:
    """Keeps opening protected connections. Anything on the shared upstream is a leak."""
    def __enter__(self):
        self.stop, self.hits, self.tries = threading.Event(), 0, 0
        self.threads = [threading.Thread(target=target) for target in (self.push, self.push, self.push, self.watch)]
        for thread in self.threads:
            thread.start()
        return self

    def push(self):
        while not self.stop.is_set():
            proc = subprocess.Popen([str(CLIENT), "plain", "tcp", "4"], stdout=subprocess.DEVNULL)
            try:
                proc.wait(timeout=0.4)
            except subprocess.TimeoutExpired:
                proc.kill()
            self.tries += 1

    def watch(self):
        while not self.stop.is_set():
            for sock in Steer.select.select([Plain.other, Plain.server], [], [], 0.2)[0]:
                sock.accept()[0].close()
                self.hits += sock is Plain.other

    def __exit__(self, *_):
        self.stop.set()
        for thread in self.threads:
            thread.join()
        Steer.drain()
        print(f"LEAK attempts {self.tries} shared-path hits {self.hits}", flush=True)
        if self.hits or not self.tries:
            raise RuntimeError(f"{self.hits} protected connections used the shared path")


def sample(label):
    script = (f"$p=Get-Process -Id {pid()}; $c=$p.TotalProcessorTime.TotalMilliseconds; Start-Sleep 15; $p.Refresh(); "
              "'{0:n2} MiB working set, {1:n2} MiB private, {2:n1} ms CPU in 15 s, {3} threads, {4} handles' -f "
              "($p.WorkingSet64/1MB),($p.PrivateMemorySize64/1MB),($p.TotalProcessorTime.TotalMilliseconds-$c),"
              "$p.Threads.Count,$p.HandleCount")
    print("RESOURCE", label, subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script],
                                                     text=True, timeout=40).strip(), flush=True)


def flows(name, families=("4", "6"), kinds=("tcp", "udp")):
    for family in families:
        for kind in kinds:
            case(f"{name}: {kind} v{family} uses the dedicated entry", Plain.check, CLIENT, family, kind)


def main():
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    token = secrets.token_hex(24)

    guard("install")
    case("waits without a proxy core", until, lambda: status().get("state") == "waiting", "first install")
    case("no proxy: application stays offline", Steer.denied, CLIENT, "tcp")
    case("no proxy: application loopback works", subprocess.run, [str(CLIENT), "pass"], check=True, timeout=15)
    case("no proxy: ordinary loopback works", subprocess.run, [str(ROOT / "Control.exe"), "pass"], check=True, timeout=15)

    core = Steer.core(token, "AI-Guard", "mihomo.exe")
    try:
        case("entry appears", until, lambda: status().get("state") == "protected", "core start to protected", 40)
        if results[-1][1] != "ok":
            raise RuntimeError("Entry never became ready")  # everything below depends on it
        # The core creates the adapter about two seconds before it accepts traffic.
        case("first connection after the core start", retry, CLIENT)
        flows("rule mode")
        case("ordinary program keeps the shared path", Plain.check, "Control.exe", "4", "tcp", ordinary=True)
        case("ordinary datagrams keep the shared path", Plain.check, "Control.exe", "4", "udp", ordinary=True)
        case("ordinary program cannot use the entry", Steer.denied, "Control.exe", "tcp-entry")
        case("ordinary proxy port closed to the application", loopback, CLIENT, 38650, False)
        case("ordinary proxy port open to others", loopback, ROOT / "Control.exe", 38650, True)
        LATER.parent.mkdir(parents=True)
        shutil.copyfile("GuardTestClient.exe", LATER)
        case("update with a new directory and name", Plain.check, LATER, "4", "tcp")
        switch(token, "direct")
        flows("direct mode", families=("4",))
        switch(token, "rule")
        case("physical source address refused", Steer.denied, CLIENT, "tcp-bound")

        with_leak("forwarding re-enabled on the entry", lambda: [weaken() for _ in range(6)])
        case("forwarding repaired: dedicated entry", retry, CLIENT)
        sample("protected idle")
        old = pid()
        subprocess.run(["taskkill", "/F", "/PID", str(old)], check=True, timeout=10, capture_output=True)
        with_leak("service killed", lambda: until(lambda: pid() not in (0, old) and status().get("state") == "protected",
                                                  "service crash to restart"))
        case("after crash: dedicated entry again", retry, CLIENT)

        before = status().get("repairs", 0)
        Steer.steer("drop-product", "-", 0)
        case("deleted rules restored", until, lambda: status().get("repairs", 0) > before, "filter repair")
        case("every rule is back", rules, status()["filters"])
        case("a broken version is refused", broken)
        case("after rollback: dedicated entry", retry, CLIENT)
        with_leak("upgrade in place", lambda: guard("install"))
        case("after upgrade: protected", until, lambda: status().get("state") == "protected", "upgrade to protected")
        case("after upgrade: dedicated entry", retry, CLIENT)
    finally:
        core.terminate()
        core.wait(timeout=10)
    case("core exit noticed", until, lambda: status().get("state") == "waiting", "core exit to waiting")
    case("core exit: application stays offline", Steer.denied, CLIENT, "tcp")
    core = Steer.core(token, "AI-Guard", "mihomo.exe")
    try:
        case("core restart noticed", until, lambda: status().get("state") == "protected", "core restart to protected", 40)
        case("core restart: dedicated entry", retry, CLIENT)
        subprocess.run(["sc.exe", "stop", "AITunGuard"], check=True, timeout=20, capture_output=True)
        time.sleep(1)
        case("stopped service still blocks", Steer.denied, CLIENT, "tcp")
        guard("repair")
        case("repair starts it again", until, lambda: status().get("state") == "protected", "repair")
        guard("uninstall")
        case("uninstall restores the shared path", Plain.check, CLIENT, "4", "tcp", ordinary=True)
        case("uninstall leaves no rules", Steer.steer, "expect-none", "-", 0)
        case("uninstall removes the service", gone)
        guard("uninstall")
    finally:
        core.terminate()
        core.wait(timeout=10)


def rules(expected):
    out = subprocess.run([str(ROOT / "Steer.exe"), "expect-none", "-", "0"], capture_output=True, text=True, timeout=15).stdout
    if int(out.split()[-1]) != expected:
        raise RuntimeError(f"{out.strip()}, expected {expected}")


def broken():
    """Same program, but its service entry point fails. The working version must return."""
    guard("install", ok=False, program=ROOT / "Broken.exe")
    until(lambda: status().get("state") == "protected", "rollback to protected")
    installed = (INSTALLED / "AITunGuard.exe").read_bytes()
    if installed != (ROOT / "AITunGuard.exe").read_bytes():
        raise RuntimeError("The broken version stayed installed")


def weaken():
    """What the core does whenever it rebuilds its adapter."""
    Steer.shell("Get-NetIPInterface -InterfaceAlias AI-Guard -AddressFamily IPv4 | "
                "Set-NetIPInterface -Forwarding Enabled -WeakHostSend Enabled -PolicyStore ActiveStore")


def with_leak(name, action):
    def body():
        with Leak():
            time.sleep(1)
            action()
            time.sleep(2)
    case(f"{name}: no shared-path connection", body)


def retry(client):
    for attempt in range(4):
        try:
            return Plain.check(client, "4", "tcp")
        except Exception:  # noqa: BLE001 - only the final state matters here
            Steer.drain()
            if attempt == 3:
                raise


def gone():
    if subprocess.run(["sc.exe", "query", "AITunGuard"], capture_output=True, timeout=10).returncode != 1060:
        raise RuntimeError("Service remains")
    if (INSTALLED / "status.json").exists() or (INSTALLED / "AITunGuard.exe").exists():
        raise RuntimeError("Files remain")


if __name__ == "__main__":
    if os.environ.get("GUARD_PRODUCT_LAB") != "1" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with Steer.upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    Steer.finish()
