"""The filtering engine of Windows itself dies and comes back, which also shows what a new start of
Windows does: it loads the stored rules and forgets the others. Hosted disposable machines only.
"""
import os
import secrets
import shutil
import subprocess
import time

import Common
from Common import Wire, case, denied, expect, rules, upstreams
from Core import prepare
from Product import APP, CLIENT, CONTROL, INSTALLED, guard, pid, retry, status, until


def engine():
    out = subprocess.run(["sc.exe", "queryex", "BFE"], capture_output=True, text=True, timeout=10).stdout
    return next((int(line.split(":")[1]) for line in out.splitlines() if "PID" in line), 0)


def renew():
    """Ends the process of the engine and starts it again, with the firewall that depends on it."""
    old = engine()
    done = subprocess.run(["taskkill", "/F", "/PID", str(old)], capture_output=True, text=True, timeout=20)
    print("ENGINE", old, done.returncode, (done.stdout + done.stderr).strip(), flush=True)
    if done.returncode:
        raise RuntimeError("The engine cannot be ended here")
    for _ in range(60):
        for name in ("BFE", "mpssvc"):
            subprocess.run(["sc.exe", "start", name], capture_output=True, timeout=20)
        if engine() not in (0, old):
            break
        time.sleep(0.5)
    if engine() in (0, old):
        raise RuntimeError("The engine did not come back")


def stopped(value):
    if value:
        subprocess.run(["sc.exe", "stop", "AILatch"], check=True, timeout=20, capture_output=True)
        until(lambda: pid() == 0, "service stopped")
    else:
        subprocess.run(["sc.exe", "start", "AILatch"], timeout=20, capture_output=True)


def main():
    wire, token = Wire(), secrets.token_hex(24)
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    guard("install")
    case("waiting", until, lambda: status().get("state") == "waiting", "install")
    count = rules()

    # Like a new start of Windows before the service runs.
    stopped(True)
    case("engine restarted, service stopped", renew)
    case("stored rules are back without the service", until, lambda: rules() == count, "stored rules", 30)
    case("stored rules: application offline", denied, wire, CLIENT)
    case("stored rules: ordinary program connects", wire.expect, CONTROL, True)
    stopped(False)
    case("service started: confirmed", until, lambda: status().get("state") == "waiting" and status().get("watching"), "service start", 40)

    # The service is running when it happens.
    case("engine restarted under the running service", renew)
    case("service recovers by itself", until, lambda: rules() == count and status().get("watching") is True
         and status().get("state") == "waiting" and time.time() - (INSTALLED / "status.json").stat().st_mtime < 5, "recovery", 90)
    case("recovered: application offline", denied, wire, CLIENT)
    before = status().get("repairs", 0)
    rules("drop")
    case("recovered: deleted rules are noticed at once", until, lambda: status().get("repairs", 0) > before, "filter repair", 5)

    core = Common.core(token)
    try:
        case("recovered: core noticed", until, lambda: status().get("state") == "protected", "core to protected", 40)
        case("recovered: proxy", retry, CLIENT)
        case("recovered: physical address refused", denied, wire, CLIENT, "tcp-bound")
        case("engine restarted beside a running core", renew)
        case("protected again", until, lambda: rules() == status().get("filters") and status().get("watching") is True
             and status().get("state") == "protected", "protected again", 90)
        case("protected again: physical address refused", denied, wire, CLIENT, "tcp-bound")
    finally:
        core.kill()
        core.wait(timeout=10)

    # Started by hand: the rules are gone after a new start of Windows, as documented.
    guard("auto-off")
    stopped(True)
    case("manual start: engine restarted", renew)
    case("manual start: no rule is left", lambda: expect(rules(), 0))
    guard("resume")
    case("manual start: resumed", denied, wire, CLIENT)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Engine" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    Common.finish()
