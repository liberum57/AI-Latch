"""The packaged single file: install, live beside the previous edition, migrate, go back, remove."""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time

from Core import prepare, ROOT
from Product import APP, CLIENT, INSTALLED, gone, guard, retry, status, until
import Steer
from Steer import case

REPOSITORY = Path(__file__).resolve().parent.parent
MENU = Path(os.environ["ProgramData"]) / "Microsoft/Windows/Start Menu/Programs/AI-TUN-Guard.lnk"
KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AITunGuard"


def app(command, program=None, code=0):
    done = subprocess.run([str(program or ROOT / "AI-TUN-Guard.exe"), command], timeout=240).returncode
    note = INSTALLED / "setup.txt"
    print("APP", command, done, note.read_text("utf8").strip() if note.exists() else "", flush=True)
    if done != code:
        raise RuntimeError(f"{command} returned {done}")


def previous_rules():
    script = "@(Get-NetFirewallRule -Group 'AI-TUN-Guard' -ErrorAction SilentlyContinue).Count"
    return int(subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script], timeout=60, text=True))


def registered(expected):
    key = subprocess.run(["reg", "query", KEY], capture_output=True, timeout=10).returncode == 0
    if key != expected or MENU.exists() != expected:
        raise RuntimeError(f"registered {key}, start menu {MENU.exists()}")


def expect(value, wanted):
    if value != wanted:
        raise RuntimeError(f"{value}, expected {wanted}")


def main():
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    shutil.copyfile("GuardTestClient.exe", CLIENT.with_name("gemini.exe"))
    subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                    str(REPOSITORY / "AiTunGuard.ps1"), "-Action", "enable"], check=True, timeout=180)
    before = previous_rules()
    print("PREVIOUS rules", before, flush=True)
    listed = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command",
        "(Get-NetFirewallRule -Group 'AI-TUN-Guard' | Get-NetFirewallApplicationFilter).Program"], text=True, timeout=60)
    if CLIENT.name.lower() not in listed.lower():
        raise RuntimeError("The previous edition does not restrict the test client")

    case("install the package", app, "--install")
    case("registered in Windows", registered, True)
    case("previous edition untouched", lambda: expect(previous_rules(), before))
    case("no migration without an active entry", app, "--retire-previous", None, 1)
    case("previous edition still untouched", lambda: expect(previous_rules(), before))

    # Both editions at once: the entry must use an address the previous one accepts.
    # The runner's own virtual switch may already occupy one of them.
    taken = subprocess.check_output(["ipconfig"], text=True, errors="replace")
    address = next(f"172.{n}.0.1" for n in (19, 18) if f" 172.{n}." not in taken)
    core = Steer.core(secrets.token_hex(24), "AI-Guard", "mihomo.exe", address)
    window = subprocess.Popen([str(INSTALLED / "AI-TUN-Guard.exe")])  # stays open during the upgrade
    try:
        case("entry ready", until, lambda: status().get("state") == "protected", "core to protected", 40)
        case("both editions active: dedicated entry works", retry, CLIENT)
        installed = INSTALLED / "AI-TUN-Guard.exe"
        case("upgrade with the window open", app, "--install")
        case("retire the previous edition", app, "--retire-previous", installed)
        case("previous rules are gone", lambda: expect(previous_rules(), 0))
        case("still protected", retry, CLIENT)
        case("restore the previous edition", app, "--restore-previous", installed)
        case("previous rules are back", lambda: expect(previous_rules(), before))
        case("retire it again", app, "--retire-previous", installed)
        (INSTALLED / "AITunGuard.exe").rename(INSTALLED / "lost.exe")
        case("offline repair of a missing program", app, "--repair", installed)
        case("repaired", until, lambda: status().get("state") == "protected", "repair")
        case("window kept running", lambda: expect(window.poll(), None))
        case("remove", app, "--uninstall", installed)
        case("nothing registered", registered, False)
        case("no rules remain", Steer.steer, "expect-none", "-", 0)
        case("service and files removed", gone)
        case("folder removed", lambda: expect(INSTALLED.exists(), False))
    finally:
        window.kill()
        core.terminate()
        core.wait(timeout=10)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Setup" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with Steer.upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    Steer.finish()
