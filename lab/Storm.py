"""The same faults over and over, at random moments and on top of each other.

Protected clients keep trying IPv4 and IPv6 the whole time, so the moment of each fault is
covered and not only the state before and after it. Hosted disposable machines only.
"""
import os
import random
import secrets
import shutil
import subprocess
import sys
import time

import Common
from Common import Wire, case, expect, rules, shell, upstreams, watched
from Core import prepare
from Network import configure, protected
from Product import (APP, CLIENT, CONTROL, INSTALLED, around_v6, capture_v6, guard, pid, retry, sample, status, until,
                     visible_v6)

KINDS = [("tcp", "4"), ("tcp", "6"), ("udp", "4"), ("udpto", "6"), ("tcp-bound", "4"), ("udp", "6")]


def storm(name, wire, action):
    def body():
        with capture_v6(name) as seen, watched(name, wire, lambda n: [str(CLIENT), "plain", *KINDS[n % len(KINDS)]]):
            action()
        expect(seen, {"tcp": 0, "udp": 0})
        visible_v6()  # zero only counts if the capture could have seen something
    case(f"{name}: nothing escapes", body)


def main():
    seed = secrets.randbelow(10**6)
    print("SEED", seed, flush=True)
    chance, wire, token = random.Random(seed), Wire(), secrets.token_hex(24)
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    guard("install")
    core = Common.core(token)

    def crash(process):
        process.kill()
        process.wait(timeout=10)

    def kill_service():
        subprocess.run(["taskkill", "/F", "/PID", str(pid())], timeout=10, capture_output=True)

    def flapping():
        nonlocal core
        for _ in range(10):
            time.sleep(chance.uniform(0, 5))  # before, during and after the adapter appears
            crash(core)
            core = Common.core(token)

    def together():
        nonlocal core
        for turn in range(5):
            first, second = (kill_service, lambda: crash(core)) if turn % 2 else (lambda: crash(core), kill_service)
            old = pid()
            first()
            second()
            core = Common.core(token)
            until(lambda: pid() not in (0, old) and status().get("state") == "protected",
                  f"service and core back, turn {turn + 1}", 45)

    def reloads():
        for _ in range(12):
            configure(token, "PUT", "/configs?force=true", {"path": "", "payload": ""})
            time.sleep(chance.uniform(0, 0.6))

    def network():
        nonlocal core
        for _ in range(2):
            crash(core)
            shell("Get-NetAdapter -Physical | Where-Object Status -eq Up | Restart-NetAdapter")
            core = Common.core(token)
            replace_v6()  # takes a few seconds, in which the clients keep trying

    def busy():
        """Twice as many endless loops as processors."""
        nonlocal core
        loops = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(2 * os.cpu_count())]
        try:
            for turn in range(4):
                crash(core)
                time.sleep(chance.uniform(0, 3))
                core = Common.core(token)
                until(lambda: status().get("state") == "protected", f"protected under load, turn {turn + 1}", 60)
        finally:
            for loop in loops:
                loop.kill()

    try:
        case("ready", protected, "core start to protected")
        with around_v6() as replace_v6:
            case("control: IPv6 of an ordinary program is visible", visible_v6)
            storm("core killed and restarted 10 times", wire, flapping)
            case("after flapping: protected", protected, "flapping to protected")
            case("after flapping: proxy", retry, CLIENT)
            storm("service and core killed together 5 times", wire, together)
            case("after both: proxy", retry, CLIENT)
            storm("12 profile reloads in a row", wire, reloads)
            case("after reloads: protected", protected, "reloads to protected")
            case("after reloads: proxy", retry, CLIENT)
            storm("adapter restarts while the core is gone", wire, network)
            case("after adapter restarts: protected", protected, "network to protected")
            case("after adapter restarts: proxy", retry, CLIENT)
            storm("core killed 4 times while every processor is busy", wire, busy)
            case("after the load: proxy", retry, CLIENT)
        case("every rule is in place", until, lambda: rules() == status().get("filters"), "all rules")
        sample("after everything")
        case("ordinary program still works", retry, CONTROL)
    finally:
        crash(core)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Storm" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    Common.finish()
