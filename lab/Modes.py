"""A core that is alive but not well: other modes, group names of real profiles, a frozen process,
foreign pipes, a changed port, faults on top of each other. Hosted disposable machines only.
"""
import _winapi
import ctypes
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time

import Common
from Common import ADAPTER, Wire, case, denied, drain, expect, rules, upstreams, watched
from Core import ROOT, prepare, switch
from Network import configure
import Plain
from Product import APP, CLIENT, CONTROL, INSTALLED, closed, guard, pid, reachable, retry, status, until

GROUP, AWAY = "🚀 节点选择", "直连 / Direct"
ntdll = ctypes.WinDLL("ntdll")


def start(token, mode="rule"):
    """Named like the profiles people really have."""
    Path("config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
external-controller-pipe: \\\\.\\pipe\\verge-mihomo-lab
secret: "{token}"
mode: {mode}
ipv6: false
log-level: warning
find-process-mode: always
hosts:
  latch-test.gemini.google.com: 127.0.0.1
dns: {{enable: false}}
tun:
  enable: true
  device: {ADAPTER}
  stack: mixed
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  route-address: [192.0.2.0/24]
  inet4-address: [198.18.0.1/30]
proxies:
  - {{name: LabNode, type: socks5, server: 127.0.0.1, port: 38657, udp: true}}
proxy-groups:
  - {{name: "{GROUP}", type: select, proxies: [LabNode, DIRECT]}}
  - {{name: "{AWAY}", type: select, proxies: [DIRECT, LabNode]}}
rules:
  - "DOMAIN,latch-test.gemini.google.com,DIRECT"
  - "MATCH,{GROUP}"
""", encoding="utf8")
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(ROOT)])


def beside():
    """Another core without an adapter, in direct mode. It has no say."""
    folder = ROOT / "beside"
    folder.mkdir()
    (folder / "config.yaml").write_text("mixed-port: 38651\nexternal-controller-pipe: \\\\.\\pipe\\a-mihomo-beside\n"
                                        "mode: direct\nlog-level: warning\ndns: {enable: false}\n", encoding="ascii")
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(folder)])


def stuck(name, count=4):
    """An ordinary program takes a fitting name, lets everyone connect and never answers."""
    kernel = ctypes.WinDLL("kernel32")

    def serve():
        while True:
            pipe = _winapi.CreateNamedPipe(rf"\\.\pipe\{name}", _winapi.PIPE_ACCESS_DUPLEX, 0, 255, 4096, 4096, 0, 0)
            kernel.ConnectNamedPipe(ctypes.c_void_p(pipe), None)
            time.sleep(3)
            _winapi.CloseHandle(pipe)
    for _ in range(count):
        threading.Thread(target=serve, daemon=True).start()


def frozen(process, stop):
    handle = ctypes.c_void_p(int(process._handle))
    if (ntdll.NtSuspendProcess if stop else ntdll.NtResumeProcess)(handle):
        raise RuntimeError("Cannot freeze the core")


def state(value, what, limit=20, **more):
    until(lambda: {"state": value, **more}.items() <= status().items(), what, limit)


def choose(token, name):
    configure(token, "PUT", "/proxies/GLOBAL", {"name": name})


def quiet(name, wire, action):
    def body():
        with watched(name, wire, lambda n: [str(CLIENT), "plain", ("tcp", "udp", "tcp-bound")[n % 3], "4"]):
            action()
        drain()
    case(f"{name}: nothing escapes", body)


def copies(count):
    """Many programs from places that no list knows, all at once."""
    before, running = status()["apps"][1], []
    try:
        for turn in range(count):
            exe = ROOT / "Copies" / f"n{turn}" / "claude.exe"
            exe.parent.mkdir(parents=True)
            shutil.copyfile(CONTROL, exe)
            running.append(subprocess.Popen([str(exe), "hold"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL))
        until(lambda: status()["apps"][1] == before + count, f"{count} unknown places covered", 15)
    finally:
        for proc in running:
            proc.kill()
            proc.wait(timeout=5)


def paced(token):
    """Five switches to Direct while an application is open. The service writes down how long each took."""
    image = CLIENT.with_name("gemini.exe")
    shutil.copyfile(CLIENT, image)
    app = subprocess.Popen([str(image), "hold"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    try:
        time.sleep(3)
        for _ in range(5):
            retry(CLIENT)  # also a line in the log that the service follows
            time.sleep(random.uniform(0.3, 1.2))
            switch(token, "direct")
            state("waiting", "timed direct to offline", 10, direct=True)
            switch(token, "rule")
            state("protected", "timed direct to online", 10, direct=False)
    finally:
        app.kill()
        app.wait(timeout=5)


def running(image):
    found = subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                            f"@(Get-Process Gemini -ErrorAction SilentlyContinue | Where-Object Path -eq '{image}').Id"],
                           capture_output=True, text=True, timeout=30).stdout
    return [int(line) for line in found.split()]


def cards(number):
    """Visible windows of one process."""
    user, found = ctypes.WinDLL("user32"), []

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    def look(window, _):
        owner = ctypes.c_ulong()
        user.GetWindowThreadProcessId(ctypes.c_void_p(window), ctypes.byref(owner))
        if owner.value == number and user.IsWindowVisible(ctypes.c_void_p(window)):
            found.append(window)
        return 1
    user.EnumWindows(look, None)
    return found


def patient(number):
    """A warning about a direct route waits for someone to be there, then leaves by itself."""
    until(lambda: cards(number), "warning is back after the outage", 5)
    time.sleep(35)  # longer than it stays once somebody is there
    expect(len(cards(number)), 1)
    ctypes.WinDLL("user32").mouse_event(1, 7, 7, 0, 0)
    begun = time.monotonic()
    time.sleep(15)
    expect(len(cards(number)), 1)
    until(lambda: not cards(number), "warning gone after someone came", 30)
    print(f"TIMING warning stayed {time.monotonic()-begun:.0f} s after the first movement", flush=True)


def kept_closed(token):
    """A blocked launch stays closed across recovery until the user launches the app again."""
    window, image, other = INSTALLED / "AI-Latch.exe", APP / "Gemini.exe", ROOT / "Gemini.exe"
    shutil.copyfile("AI-Latch.exe", window)
    for path in (image, other):
        shutil.copyfile(CLIENT, path)
    key = ["reg", "add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "AI Latch"]
    subprocess.run([*key, "/d", f'"{window}" --watch', "/f"], check=True, capture_output=True, timeout=10)
    guard("record-on")
    helper = subprocess.Popen([str(window), "--watch"])
    folder, open_now = Path(os.environ["LOCALAPPDATA"]) / "AILatch", []

    def launch(path):
        open_now.append(subprocess.Popen([str(path)], creationflags=subprocess.CREATE_NEW_CONSOLE))
        return open_now[-1]
    try:
        time.sleep(8)
        for cut, back in ((lambda: switch(token, "direct"), lambda: switch(token, "rule")),
                          (lambda: configure(token, "PATCH", "/configs", {"tun": {"enable": False}}),
                           lambda: configure(token, "PATCH", "/configs", {"tun": {"enable": True}}))):
            before = launch(image)
            time.sleep(7)
            cut()
            state("waiting", "outage for the helper", 15)
            expect(status().get("blockedSince", 0) > 0, True)
            time.sleep(1)
            expect(before.poll(), None)  # open before the outage: never touched
            before.kill()
            before.wait(timeout=5)
            time.sleep(1)
            same_name = launch(other)
            begun = time.monotonic()
            launch(image).wait(timeout=5)
            print(f"TIMING opened during the outage, closed after {time.monotonic()-begun:.2f} s", flush=True)
            time.sleep(2)
            expect((running(image), same_name.poll()), ([], None))
            back()
            state("protected", "outage over for the helper", 40, observed=True, direct=False)
            time.sleep(5)  # allow multiple scans after the service has confirmed recovery
            expect((running(image), helper.poll()), ([], None))
            manual = launch(image)
            time.sleep(2)
            expect((manual.poll(), running(image)), (None, [manual.pid]))
            manual.kill()
            manual.wait(timeout=5)
            same_name.kill()
            time.sleep(6)  # the regular look notices that it is closed
        case("a warning waits for someone at the computer", patient, helper.pid)
        notes = "".join(p.read_text("utf8") for p in folder.glob("notices-*.log"))
        print("\n".join("TIMING " + line for line in notes.splitlines()), flush=True)
        expect([notes.count(word) for word in (" kept-closed Gemini ", " reopened Gemini ", " offered Gemini ", "failed")], [2, 0, 0, 0])
        expect((notes.count("shown Blocked Gemini closed"), notes.count("shown-again Halted")), (1, 1))
        expect("shown Halted" in notes and "seen-after=" in notes, True)
    finally:
        subprocess.run(["reg", "delete", key[2], "/v", "AI Latch", "/f"], capture_output=True, timeout=10)
        helper.kill()
        helper.wait(timeout=5)
        for item in open_now:
            item.kill()
            item.wait(timeout=5)


def rule_trip(wire):
    """A live, named connection through the real core, terminated on the same VM."""
    image = CLIENT.with_name("gemini.exe")
    shutil.copyfile(CLIENT, image)
    guard("record-on")
    with socket.create_server(("127.0.0.1", 38664)) as listener:
        listener.settimeout(8)
        for process in (CONTROL, image):
            before = time.monotonic()
            child = subprocess.Popen([str(process), "rule"], stdin=subprocess.PIPE)
            try:
                with listener.accept()[0]:
                    if process == CONTROL:
                        time.sleep(1.5)
                        state("protected", "unrelated process ignored", 3, inspected=True, direct=False)
                    else:
                        until(lambda: subprocess.run([str(image), "reach", "38650"], timeout=6).returncode == 1,
                              "rule: blocked live app", 10)
                        denied_at = time.monotonic()
                        state("waiting", "rule direct to offline", 10, ruleBlock=True, direct=True)
                        print(f"RULE live refusal {denied_at-before:.3f}s full report {time.monotonic()-before:.3f}s", flush=True)
            finally:
                child.kill()
                child.wait(timeout=5)
    time.sleep(5)  # the service sums up what was refused every two seconds
    expect(status()["ruleBlock"], True)
    closed(CLIENT, 38650)
    reachable(CONTROL, 38650)
    denied(wire, CLIENT)
    old = pid()
    subprocess.run(["taskkill", "/F", "/PID", str(old)], check=True, timeout=10, capture_output=True)
    until(lambda: pid() not in (0, old) and status().get("ruleBlock") is True, "rule block survived restart", 45)
    closed(CLIENT, 38650)
    guard("recheck")
    state("protected", "explicit retry", direct=False, ruleBlock=False)
    retry(CLIENT)
    guard("record-off")
    logs = list(INSTALLED.glob("events-*.log"))
    expect(0 < len(logs) <= 7 and all(p.stat().st_size <= 1024 * 1024 for p in logs), True)
    data = "".join(p.read_text("ascii") for p in logs)
    for line in data.splitlines():
        if any(kind in line for kind in (" timing ", " traffic ", " service ", " health ", " error ", " refusals ")):
            print("TIMING", line, flush=True)
    expect("rule-block" in data and "protected" in data, True)
    expect("(gate)" in data and "(programs)" not in data, True)
    expect("service version=" in data and "timing release cause=mode usable=1" in data, True)
    expect("refusals are not counted" in data, False)
    expect(bool(re.search(r"traffic refused-out=[1-9]", data)), True)  # Windows confirms that the rules work
    expect(bool(re.search(r" direct-own=[1-9]", data)), True)  # and the core that something went out before
    expect(any(text in data for text in ("gemini", "127.0.0.1", "google.com", "38650", "\\", "://")), False)


def main():
    seed = secrets.randbelow(10**6)
    print("SEED", seed, flush=True)
    chance, wire, token = random.Random(seed), Wire(), secrets.token_hex(24)
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    guard("install")
    guard("record-on")
    stuck("a-mihomo-stuck")
    aside, core = beside(), None
    try:
        time.sleep(8)
        case("no adapter: an unrelated direct core changes nothing", denied, wire, CLIENT)
        core = start(token)
        case("core found beside foreign pipes", state, "protected", "core start to observed", 40, observed=True, direct=False)
        case("rule mode: proxy", retry, CLIENT)

        switch(token, "global")
        choose(token, GROUP)
        case("Global, group with a node", state, "protected", "global with a node", observed=True, direct=False)
        case("Global, group with a node: proxy", retry, CLIENT)
        choose(token, AWAY)
        case("Global, group that ends direct", state, "waiting", "global group to offline", observed=True, direct=True)
        case("Global, group that ends direct: offline", denied, wire, CLIENT)
        configure(token, "PUT", "/proxies/" + "%E7%9B%B4%E8%BF%9E%20%2F%20Direct", {"name": "LabNode"})
        case("the same group with a node", state, "protected", "group back to a node", observed=True, direct=False)
        case("the same group with a node: proxy", retry, CLIENT)

        switch(token, "direct")
        case("Direct", state, "waiting", "direct to offline", direct=True)
        configure(token, "PATCH", "/configs", {"mixed-port": 39650})
        case("the proxy port moves while Direct", until, lambda: subprocess.run(
            [str(CLIENT), "reach", "39650"], timeout=10).returncode == 1, "moved port closed", 15)
        case("the moved port is open for others", reachable, CONTROL, 39650)
        configure(token, "PATCH", "/configs", {"mixed-port": 38650})
        case("the port moves back", until, lambda: subprocess.run(
            [str(CLIENT), "reach", "38650"], timeout=10).returncode == 1, "port closed again", 15)

        def service_dies():
            for _ in range(3):
                old = pid()
                subprocess.run(["taskkill", "/F", "/PID", str(old)], timeout=10, capture_output=True)
                until(lambda: pid() not in (0, old) and status().get("direct") is True, "service back in Direct", 40)
        quiet("Direct, service killed 3 times", wire, service_dies)
        case("Direct, service back: local port closed", closed, CLIENT, 38650)
        guard("pause")
        case("Direct, paused: no rules", lambda: expect(rules(), 0))
        guard("resume")
        case("Direct, resumed", state, "waiting", "resume in Direct", direct=True)
        case("Direct, resumed: offline", denied, wire, CLIENT)

        def freeze():
            frozen(core, True)
            try:
                state("waiting", "frozen core unverified", 20, direct=True, observed=False)
                time.sleep(8)
                expect(status().get("direct"), True)
            finally:
                frozen(core, False)
        quiet("Direct, core frozen", wire, freeze)
        case("Direct, core answers again", state, "waiting", "thaw in Direct", direct=True, observed=True)

        configure(token, "PATCH", "/configs", {"tun": {"enable": False}})
        time.sleep(6)
        case("Direct, Tun Mode off: local port closed", closed, CLIENT, 38650)
        configure(token, "PATCH", "/configs", {"tun": {"enable": True}})

        def dies():
            nonlocal core
            core.kill()
            core.wait(timeout=10)
            time.sleep(6)
            expect(status().get("direct"), True)
            core = start(token)
            state("protected", "core back in rule mode", 40, observed=True, direct=False)
        quiet("Direct, core killed and back in rule mode", wire, dies)
        case("back in rule mode: proxy", retry, CLIENT)
        case("back in rule mode: local port open", reachable, CLIENT, 38650)

        def freeze_rule():
            frozen(core, True)
            try:
                state("protected", "frozen core unverified in rule mode", 25, observed=False)
            finally:
                frozen(core, False)
        quiet("rule mode, core frozen", wire, freeze_rule)
        case("rule mode, core answers again", state, "protected", "thaw", observed=True)
        case("rule mode, after the freeze: proxy", retry, CLIENT)

        def flips():
            """Only this service is judged: in Direct the core itself may send for a moment."""
            for turn in range(15):
                switch(token, ("direct", "rule", "global")[turn % 3])
                time.sleep(chance.uniform(0, 2.5))
            switch(token, "rule")
        flips()
        case("15 quick changes of mode, then rule", state, "protected", "flips to protected", observed=True, direct=False)
        case("after the changes: proxy", retry, CLIENT)
        case("after the changes: physical address refused", denied, wire, CLIENT, "tcp-bound")
        case("five timed switches to Direct", paced, token)
        case("opened during an outage: stays closed until a new launch", kept_closed, token)
        case("20 programs from unknown places", copies, 20)
        case("every rule is in place", until, lambda: rules() == status().get("filters"), "all rules")
        case("notifications still active", lambda: expect((status().get("watching"), status().get("watchError")), (True, 0)))
        case("ordinary program still works", retry, CONTROL)
        case("real rule block, persistence, explicit recovery and local history", rule_trip, wire)
        print("STATUS", json.dumps({k: v for k, v in status().items() if k != "ranges"}), flush=True)
    finally:
        for item in (core, aside):
            if item:
                item.kill()
                item.wait(timeout=10)
    case("no core: offline", denied, wire, CLIENT)
    guard("uninstall")
    case("removed: connects directly", wire.expect, CLIENT, True)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Modes" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    Common.finish()
