"""Install the real service on a disposable hosted machine and break things around it.

The product contains no test binding. A synthetic client simply sits where a real
application would be installed. Upstreams are local mocks and targets are
documentation prefixes, so nothing reaches a public address.
"""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

import Common
import Plain
from Common import ADAPTER, Wire, case, denied, drain, expect, finish, results, rules, shell, upstreams, watched
from Core import ROOT, prepare, switch

INSTALLED = Path(os.environ["ProgramFiles"]) / "AILatch"
FORMER = INSTALLED.with_name("AITunGuard")  # service and folder up to the first builds of 1.2.0
APP = Path(os.environ["LOCALAPPDATA"]) / "Google" / "Gemini"
CLIENT = APP / "app-1.0" / "GuardTestClient.exe"
SIBLING = APP.with_name("Gemini 2") / "GuardTestClient.exe"
CONTROL = ROOT / "Control.exe"
LATER = APP / "app-2.0.0-beta" / "resources" / "renamed background helper.exe"


def guard(*args, ok=True, program=None):
    done = subprocess.run([str(program or ROOT / "AILatch.exe"), *args], capture_output=True, text=True, timeout=60)
    print("GUARD", *args, done.returncode, (done.stdout + done.stderr).strip(), flush=True)
    if ok and done.returncode:
        raise RuntimeError("Command failed: " + " ".join(args))


def exists(service):
    return subprocess.run(["sc.exe", "query", service], capture_output=True, timeout=10).returncode != 1060


def home():
    """The folder of the installation in charge. It has the same name as its service."""
    return FORMER if not exists(INSTALLED.name) and exists(FORMER.name) else INSTALLED


def status():
    try:
        return json.loads((home() / "status.json").read_text("utf8"))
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
    out = subprocess.check_output(["sc.exe", "queryex", home().name], text=True, timeout=10)
    return next(int(line.split(":")[1]) for line in out.splitlines() if "PID" in line)


def reachable(exe, port):
    subprocess.run([str(exe), "reach", str(port)], check=True, timeout=10)


def closed(exe, port):
    done = subprocess.run([str(exe), "reach", str(port)], timeout=10)
    if done.returncode != 1:  # refused by Windows, not merely unanswered
        raise RuntimeError(f"Local port not closed: {done.returncode}")


def prepared(wire):
    image = ROOT / "Portable" / "codex.exe"
    image.parent.mkdir()
    similar = image.with_name("codex.exe.helper.exe")
    for path in (image, similar):
        shutil.copyfile(CONTROL, path)
    guard("prepare", image)
    denied(wire, image)
    wire.expect(similar, True)
    guard("repair")
    denied(wire, image)
    wire.expect(similar, True)
    if subprocess.run([str(ROOT / "AILatch.exe"), "prepare", str(similar)], timeout=20).returncode == 0:
        raise RuntimeError("Accepted an unrelated program")


def unlisted(wire):
    copy = ROOT / "Unlisted" / "claude.exe"
    copy.parent.mkdir(exist_ok=True)
    shutil.copyfile(CONTROL, copy)
    before = status()["apps"][1]
    proc = subprocess.Popen([str(copy), "hold"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    try:
        until(lambda: status()["apps"][1] > before, "unknown place to covered", 12)
        denied(wire, copy, "tcp-bound")
        Plain.check(copy, "4", "tcp")
    finally:
        proc.kill()
        proc.wait(timeout=5)


def transition(token, wire):
    """Measure the polling window separately from enforcement after commit."""
    import threading
    # Keep a named protected program running so the early pass can see it.
    running = CLIENT.with_name("gemini.exe")
    shutil.copyfile(CLIENT, running)
    holder = subprocess.Popen([str(running), "hold"], stdin=subprocess.PIPE)
    stop = threading.Event()
    observations = []

    def probe():
        while not stop.is_set():
            started = time.monotonic()
            result = subprocess.run([str(running), "reach", "38650"], timeout=6).returncode
            observations.append((started, result, time.monotonic()))
            stop.wait(0.08)

    thread = threading.Thread(target=probe)
    thread.start()
    try:
        until(lambda: any(code == 0 for _, code, _ in observations), "pre-switch control", 8)
        before = time.monotonic()
        packets = wire.count
        switch(token, "direct")
        until(lambda: status().get("direct") is True, "direct mode to offline", 10)
        committed = time.monotonic()
        time.sleep(1)
    finally:
        stop.set()
        thread.join()
        holder.kill()
        holder.wait(timeout=5)
    after = [c for t, c, _ in observations if t >= committed]
    last = max((t - before for t, c, _ in observations if c == 0 and t >= before), default=0)
    first = min((finished-before for t, c, finished in observations if t >= before and c == 1), default=None)
    if first is None:
        raise RuntimeError("No denied connection after Direct")
    print(f"TRANSITION confirmation {committed-before:.3f}s first denied probe completed {first:.3f}s "
          f"last local success {last:.3f}s probes after {len(after)}")
    expect(bool(after) and all(c == 1 for c in after), True)
    expect(first < 1, True)  # the application was opened a moment ago, which must not slow the check down
    expect(wire.count, packets)


def sample(label):
    script = (f"$p=Get-Process -Id {pid()}; $c=$p.TotalProcessorTime.TotalMilliseconds; Start-Sleep 15; $p.Refresh(); "
              "'{0:n2} MiB working set, {1:n2} MiB private, {2:n1} ms CPU in 15 s, {3} threads, {4} handles' -f "
              "($p.WorkingSet64/1MB),($p.PrivateMemorySize64/1MB),($p.TotalProcessorTime.TotalMilliseconds-$c),"
              "$p.Threads.Count,$p.HandleCount")
    print("RESOURCE", label, subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script],
                                                     text=True, timeout=40).strip(), flush=True)


@contextlib.contextmanager
def capture_v6(label):
    """IPv6 packets to the test target that reach an adapter, as Windows' own packet monitor sees them."""
    def monitor(*args):
        return subprocess.run(["pktmon.exe", *args], capture_output=True, text=True, errors="replace", timeout=60)
    for name in ("v6.etl", "v6.txt"):
        (ROOT / name).unlink(missing_ok=True)
    monitor("filter", "remove")
    monitor("filter", "add", "lab", "-i", "2001:db8:42::42")
    begun = monitor("start", "--capture", "--type", "flow", "--pkt-size", "0", "--file-name", str(ROOT / "v6.etl"))
    seen = {"tcp": 0, "udp": 0}
    try:
        yield seen
    finally:
        monitor("stop")
    monitor("etl2txt", str(ROOT / "v6.etl"), "--out", str(ROOT / "v6.txt"))
    if not (ROOT / "v6.txt").exists():
        raise RuntimeError("No capture: " + begun.stdout + begun.stderr)
    # The tool writes UTF-16 or UTF-8 depending on its version. Everything of interest is ASCII.
    lines = (ROOT / "v6.txt").read_bytes().replace(b"\0", b"").decode("ascii", "replace").splitlines()
    for line in lines:
        if "> 2001:db8:42::42.38659" in line:
            seen["udp" if "udp" in line.lower() else "tcp"] += 1
    print("IPV6", label, seen, "of", len(lines), "lines", flush=True)


def sent_v6(exe):
    with capture_v6(exe.name) as seen:
        procs = [subprocess.Popen([str(exe), "plain", kind, "6"], stdout=subprocess.DEVNULL) for kind in ("tcp", "udp", "udpto")]
        time.sleep(4)
        for proc in procs:
            proc.kill()
            proc.wait(timeout=5)
    return seen


@contextlib.contextmanager
def around_v6():
    """There is no public IPv6 here. An address, a route that wins over the proxy adapter and a
    fixed neighbour make packets really leave. The ordinary program proves that they do."""
    nic = shell(f"(Get-NetIPInterface -AddressFamily IPv6 -ConnectionState Connected | Where-Object {{ $_.InterfaceAlias "
                f"-notlike 'Loopback*' -and $_.InterfaceAlias -ne '{ADAPTER}' }} | Select-Object -First 1).ifIndex")
    place = (f"New-NetIPAddress -InterfaceIndex {nic} -IPAddress 2001:db8:43::1 -PrefixLength 64 -PolicyStore ActiveStore | Out-Null; "
          f"New-NetRoute -InterfaceIndex {nic} -DestinationPrefix 2001:db8:42::42/128 -PolicyStore ActiveStore | Out-Null; "
          f"New-NetNeighbor -InterfaceIndex {nic} -IPAddress 2001:db8:42::42 -LinkLayerAddress 020000000042 "
          "-State Permanent -PolicyStore ActiveStore | Out-Null; Start-Sleep 3")
    remove = (f"Remove-NetNeighbor -InterfaceIndex {nic} -IPAddress 2001:db8:42::42 -Confirm:$false; "
              f"Remove-NetRoute -InterfaceIndex {nic} -DestinationPrefix 2001:db8:42::42/128 -Confirm:$false; "
              "Remove-NetIPAddress -IPAddress 2001:db8:43::1 -Confirm:$false")
    shell(place)
    try:
        # An adapter restart forgets all of it. Whoever restarts one calls this afterwards.
        yield lambda: shell(f"$ErrorActionPreference='SilentlyContinue'; {remove}; {place}; exit 0")
    finally:
        shell(f"$ErrorActionPreference='SilentlyContinue'; {remove}; exit 0")


def visible_v6():
    ordinary = sent_v6(CONTROL)
    if not ordinary["tcp"] or not ordinary["udp"]:
        raise RuntimeError("The packet monitor does not see an ordinary program")


def refused_v6():
    with around_v6():
        visible_v6()
        expect(sent_v6(CLIENT), {"tcp": 0, "udp": 0})


def flows(name, exe):
    for family in ("4", "6"):
        for kind in ("tcp", "udp", "udpto"):
            case(f"{name}: {kind} v{family} through the proxy", Plain.check, exe, family, kind)


def package_rules(per_family):
    report = status()
    if sys.getwindowsversion().build < 26100:  # no such condition, known and not retried
        expect((report["familyError"], report["families"], rules("packages")), (50, [], 0))
        return
    expect(report["familyError"], 0)
    expect(set(report["families"]), {"OpenAI.Codex_2p2nqsd0c76g0", "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0", "Claude_pzs8sxrjxfjjc"})
    expect(rules("packages"), 3 * per_family)


def controls(wire):
    def verify(enabled, active):
        start = shell("(Get-Service AILatch).StartType.ToString()")
        expect(start, "Automatic" if enabled else "Manual")
        expect(pid() != 0, active)
        total = rules()
        expect(total > 0, active)
        expect(rules("persistent"), total if enabled else 0)
        expect(status()["state"], "waiting" if active else "paused")
        if active:
            denied(wire, CLIENT)
        else:
            wire.expect(CLIENT, True)

    old = pid()
    guard("auto-off")
    verify(False, True)
    expect(pid(), old)
    # Static rules must survive loss of the worker within this boot.
    subprocess.run(["sc.exe", "stop", "AILatch"], check=True, timeout=20, capture_output=True)
    until(lambda: pid() == 0, "manual service stop")
    denied(wire, CLIENT)
    guard("resume")
    verify(False, True)
    guard("pause")
    verify(False, False)
    guard("auto-on")
    verify(True, False)
    guard("install")
    verify(True, False)
    guard("auto-off")
    verify(False, False)
    guard("resume")
    verify(False, True)
    guard("install")
    verify(False, True)
    old = pid()
    guard("auto-on")
    expect(pid(), old)
    verify(True, True)
    guard("pause")
    verify(True, False)
    guard("resume")
    verify(True, True)


def main():
    wire = Wire()
    for path in (CLIENT, SIBLING):
        path.parent.mkdir(parents=True)
        shutil.copyfile("GuardTestClient.exe", path)
    token = secrets.token_hex(24)
    case("control: without the product the application connects directly", wire.expect, CLIENT, True)

    guard("install")
    case("waits without a proxy core", until, lambda: status().get("state") == "waiting", "first install")
    case("independent package blocks without a tunnel", package_rules, 4)
    LATER.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", LATER)  # its rule exists before the file does
    for label, exe in (("application", CLIENT), ("later version with a new name", LATER)):
        for kind in ("tcp", "udp", "udpto"):
            case(f"no proxy: {label} stays offline, {kind}", denied, wire, exe, kind)
    case("no proxy: IPv6 packets leave for the ordinary program only", refused_v6)
    case("no proxy: application loopback works", subprocess.run, [str(CLIENT), "pass"], check=True, timeout=15)
    case("no proxy: ordinary program connects directly, tcp", wire.expect, CONTROL, True)
    case("no proxy: ordinary program connects directly, udp", wire.expect, CONTROL, True, "udp")
    case("no proxy: similar folder name is not restricted", wire.expect, SIBLING, True)
    case("pause and startup are independent, including across upgrades", controls, wire)
    case("rule and adapter notifications active", lambda: expect(status().get("watching"), True))
    case("portable file protected on first launch and after repair, sibling unaffected", prepared, wire)

    core = Common.core(token)
    try:
        case("proxy adapter noticed", until, lambda: status().get("state") == "protected", "core start to protected", 40)
        if results[-1][1] != "ok":
            raise RuntimeError("The adapter never became ready")  # everything below depends on it
        # The core creates the adapter about two seconds before it accepts traffic.
        case("first connection after the core start", retry, CLIENT)
        case("independent package blocks with a tunnel", package_rules, 6)
        flows("application", CLIENT)
        flows("ordinary program", CONTROL)
        case("later version with a new name", Plain.check, LATER, "4", "tcp")
        case("local proxy port usable by the application", reachable, CLIENT, 38650)

        case("control: an ordinary program can pick the physical address", wire.expect, CONTROL, True, "tcp-bound")
        case("physical source address refused, tcp", denied, wire, CLIENT, "tcp-bound")
        case("physical source address refused, udp", denied, wire, CLIENT, "udp-bound")
        hop = shell(f"(Get-NetRoute -InterfaceAlias {ADAPTER} -DestinationPrefix 192.0.2.0/24).NextHop")
        shell(f"Remove-NetRoute -InterfaceAlias {ADAPTER} -DestinationPrefix 192.0.2.0/24 -Confirm:$false")
        case("control: without the proxy route ordinary traffic leaves directly", wire.expect, CONTROL, True)
        case("control: the adapter address can leave through another adapter", wire.expect, CONTROL, True, "tcp-tunnel")
        case("proxy route missing: application stays offline", denied, wire, CLIENT)
        case("proxy route missing: adapter address refused, tcp", denied, wire, CLIENT, "tcp-tunnel")
        case("proxy route missing: adapter address refused, udp", denied, wire, CLIENT, "udp-tunnel")
        shell(f"New-NetRoute -InterfaceAlias {ADAPTER} -DestinationPrefix 192.0.2.0/24 -NextHop {hop} "
              "-RouteMetric 0 -PolicyStore ActiveStore | Out-Null")
        case("proxy route back", retry, CLIENT)

        case("proxy running, IPv6 route around it: only the ordinary program leaves", refused_v6)

        case("core response verified", until, lambda: status().get("observed") is True, "core observation", 12)
        case("Direct transition measured from before the switch", transition, token, wire)
        case("Direct mode: application offline", denied, wire, CLIENT)
        case("Direct mode: local proxy port closed", closed, CLIENT, 38650)
        case("Direct mode: ordinary program unaffected", reachable, CONTROL, 38650)
        case("Direct mode: application loopback works", subprocess.run, [str(CLIENT), "pass"], check=True, timeout=15)
        switch(token, "rule")
        case("rule mode noticed", until, lambda: status().get("state") == "protected", "rule mode to protected", 15)
        case("rule mode again", retry, CLIENT)
        case("local proxy port open again", reachable, CLIENT, 38650)
        switch(token, "global")  # its group starts with DIRECT
        case("Global mode without a node noticed", until, lambda: status().get("direct") is True, "global direct to offline", 15)
        switch(token, "rule")
        case("rule mode after Global", until, lambda: status().get("state") == "protected", "global to protected", 15)
        case("a copy from an unknown place is covered", unlisted, wire)

        sample("protected idle")
        old = pid()
        subprocess.run(["taskkill", "/F", "/PID", str(old)], check=True, timeout=10, capture_output=True)
        breaking("service killed", wire, lambda: until(
            lambda: pid() not in (0, old) and status().get("state") == "protected", "service crash to restart"))
        case("after crash: proxy", retry, CLIENT)

        before = status().get("repairs", 0)
        rules("drop")
        case("deleted rules restored", until, lambda: status().get("repairs", 0) > before, "filter repair")
        case("every rule is back", until, lambda: rules() == status().get("filters"), "all rules")
        case("a broken version is refused", broken)
        case("after rollback: proxy", retry, CLIENT)
        breaking("upgrade in place", wire, lambda: guard("install"))
        case("after upgrade: protected", until, lambda: status().get("state") == "protected", "upgrade to protected")
        case("after upgrade: proxy", retry, CLIENT)

        breaking("core killed", wire, lambda: (core.kill(), core.wait(timeout=10)))
        case("core exit noticed", until, lambda: status().get("state") == "waiting", "core exit to waiting")
        case("core exit: application stays offline", denied, wire, CLIENT)
        case("core exit: ordinary program connects directly", wire.expect, CONTROL, True)

        core = Common.core(token)
        case("core restart noticed", until, lambda: status().get("state") == "protected", "core restart to protected", 40)
        case("core restart: proxy", retry, CLIENT)
        subprocess.run(["sc.exe", "stop", "AILatch"], check=True, timeout=20, capture_output=True)
        time.sleep(1)
        case("service stopped: proxy still works", retry, CLIENT)
        breaking("core killed while the service is stopped", wire, lambda: (core.kill(), core.wait(timeout=10)))
        case("service and core stopped: application stays offline", denied, wire, CLIENT)
        core = Common.core(token)
        guard("repair")
        case("repair starts it again", until, lambda: status().get("state") == "protected", "repair", 40)
        case("after repair: proxy", retry, CLIENT)
        case("pause while Clash is running", guard, "pause")
        case("pause removes filters", lambda: expect(rules(), 0))
        case("resume while Clash is running", guard, "resume")
        case("resumed: proxy", retry, CLIENT)
        case("resumed: bound physical address still refused", denied, wire, CLIENT, "tcp-bound")
        guard("uninstall")
        case("uninstall leaves no rules", lambda: expect(rules(), 0))
        case("uninstall removes the service", gone)
        case("after removal: Clash works as before", retry, CLIENT)
        guard("uninstall")
    finally:
        core.kill()
        core.wait(timeout=10)
    case("everything removed: the application connects directly again", wire.expect, CLIENT, True)


def broken():
    """Same program, but its service entry point fails. The working version must return."""
    guard("install", ok=False, program=ROOT / "Broken.exe")
    until(lambda: status().get("state") == "protected", "rollback to protected")
    installed = (INSTALLED / "AILatch.exe").read_bytes()
    if installed != (ROOT / "AILatch.exe").read_bytes():
        raise RuntimeError("The broken version stayed installed")


def breaking(name, wire, action):
    """The upstream answers nobody here. Only the physical adapter matters."""
    def body():
        with watched(name, wire, lambda _: [str(CLIENT), "plain", "tcp", "4"]):
            action()
        drain()
    case(f"{name}: nothing escapes", body)


def retry(client):
    for attempt in range(4):
        try:
            return Plain.check(client, "4", "tcp")
        except Exception:  # noqa: BLE001 - only the final state matters here
            drain()
            if attempt == 3:
                raise


def gone():
    if exists(INSTALLED.name) or exists(FORMER.name):
        raise RuntimeError("Service remains")
    if (INSTALLED / "status.json").exists() or (INSTALLED / "AILatch.exe").exists() or FORMER.exists():
        raise RuntimeError("Files remain")


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Product" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    finish()
