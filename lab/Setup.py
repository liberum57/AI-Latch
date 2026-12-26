"""The packaged single file: install, live beside the previous edition, migrate, update, remove."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import urllib.request

from Core import prepare, ROOT
from Product import APP, CLIENT, INSTALLED, gone, guard, pid, retry, status, until
import Common
from Common import case, expect, finish, rules, upstreams

REPOSITORY = Path(__file__).resolve().parent.parent
PREVIOUS = Path(os.environ["ProgramFiles"]) / "AI-TUN-Guard"
MENU = Path(os.environ["ProgramData"]) / "Microsoft/Windows/Start Menu/Programs/AI-TUN-Guard.lnk"
KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AITunGuard"


def app(command, program=None, code=0):
    done = subprocess.run([str(program or ROOT / "AI-TUN-Guard.exe"), command], timeout=240).returncode
    note = INSTALLED / "setup.txt"
    print("APP", command, done, note.read_text("utf8").strip() if note.exists() else "", flush=True)
    if done != code:
        raise RuntimeError(f"{command} returned {done}")


def buttons(process):
    """Visible controls of a program's window, by text."""
    user, found = ctypes.WinDLL("user32"), {}
    kind = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def text(handle):
        out = ctypes.create_unicode_buffer(512)
        user.GetWindowTextW(handle, out, 512)
        return out.value

    @kind
    def child(handle, _):
        if user.IsWindowVisible(handle):
            found[text(handle)] = handle
        return True

    @kind
    def top(handle, _):
        owner = wintypes.DWORD()
        user.GetWindowThreadProcessId(handle, ctypes.byref(owner))
        if owner.value == process.pid and user.IsWindowVisible(handle):
            user.EnumChildWindows(handle, child, 0)
        return True

    user.EnumWindows(top, 0)
    return found


def release_package():
    url = "https://github.com/liberum57/AI-TUN-Guard/releases/download/v1.0.0/AI-TUN-Guard.exe"
    with urllib.request.urlopen(url, timeout=45) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != "fa45850fd4dd466c0dbe07e978d127cf1f8a8f314ecc265ed0c3c5a504007b53":
        raise RuntimeError("Wrong 1.0.0 release digest")
    path = ROOT / "previous.exe"
    path.write_bytes(data)
    return path


def update_button(same, published=False):
    """A newer package offers the update in its window, and one click performs it."""
    until(lambda: "Uninstall" in buttons(same), "window of the installed version")
    if any(text.startswith("Update to") for text in buttons(same)):
        raise RuntimeError("Offers an update to the same version")
    version, old = status()["version"], pid()
    if published:
        expect(version, "1.0.0")
        version = Common.shell("([version](Get-Item .\\AI-TUN-Guard.exe).VersionInfo.FileVersion).ToString(3)")
    else:
        file = INSTALLED / "status.json"
        file.write_text(json.dumps({**status(), "version": "0.2.9"}), "utf8")
    package = subprocess.Popen([str(ROOT / "AI-TUN-Guard.exe")])
    try:
        until(lambda: f"Update to {version}" in buttons(package), "update button")
        ctypes.WinDLL("user32").PostMessageW(wintypes.HWND(buttons(package)[f"Update to {version}"]), 0x00F5, 0, 0)
        until(lambda: pid() not in (0, old) and status().get("version") == version
              and status().get("state") == "protected", "click to updated", 60)
        until(lambda: any("Updated." in text for text in buttons(package)), "message")
        expect(any(text.startswith("Update to") for text in buttons(package)), False)
    finally:
        package.kill()


def previous_rules():
    script = "@(Get-NetFirewallRule -Group 'AI-TUN-Guard' -ErrorAction SilentlyContinue).Count"
    return int(subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script], timeout=60, text=True))


def registered(expected):
    key = subprocess.run(["reg", "query", KEY], capture_output=True, timeout=10).returncode == 0
    if key != expected or MENU.exists() != expected:
        raise RuntimeError(f"registered {key}, start menu {MENU.exists()}")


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

    published = os.getenv("GUARD_UPGRADE_SMOKE") == "true"
    case("install the package", app, "--install", release_package() if published else None)
    case("registered in Windows", registered, True)
    case("previous edition untouched", lambda: expect(previous_rules(), before))
    case("no migration without a running proxy", app, "--retire-previous", None, 1)
    case("previous edition still untouched", lambda: expect(previous_rules(), before))

    core = Common.core(secrets.token_hex(24))
    window = subprocess.Popen([str(INSTALLED / "AI-TUN-Guard.exe")])  # stays open during the upgrade
    try:
        case("proxy adapter noticed", until, lambda: status().get("state") == "protected", "core to protected", 40)
        case("both editions active: proxy works", retry, CLIENT)
        installed = INSTALLED / "AI-TUN-Guard.exe"
        saved = INSTALLED / "previous-edition"  # what versions before 1.0 left behind
        saved.mkdir()
        (saved / "config.json").write_text("{}")
        if published:
            case("one-click upgrade from the published 1.0.0 with its window open", update_button, window, True)
        else:
            case("upgrade with the window open", app, "--install")
        case("the copy kept by older versions is gone", lambda: expect(saved.exists(), False))
        case("after the upgrade: protected", until, lambda: status().get("state") == "protected", "upgrade to protected")
        if not published:
            case("a newer package updates with one click", update_button, window)
        case("after the update: proxy works", retry, CLIENT)
        case("retire the previous edition", app, "--retire-previous", installed)
        case("previous rules are gone", lambda: expect(previous_rules(), 0))
        case("still protected", retry, CLIENT)
        case("previous edition is removed", lambda: expect(PREVIOUS.exists(), False))
        case("nothing left to retire", app, "--retire-previous", installed)
        case("manual startup via package", app, "--auto-off", installed)
        case("pause via package", app, "--pause", installed)
        case("paused, no filters", lambda: expect(rules(), 0))
        case("still installed", registered, True)
        case("enable startup while paused", app, "--auto-on", installed)
        case("still paused", lambda: expect(status().get("state"), "paused"))
        case("resume via package", app, "--resume", installed)
        case("resume restores protection", until, lambda: status().get("state") == "protected", "resume")
        case("resumed: proxy", retry, CLIENT)
        (INSTALLED / "AITunGuard.exe").rename(INSTALLED / "lost.exe")
        case("offline repair of a missing program", app, "--repair", installed)
        case("repaired", until, lambda: status().get("state") == "protected", "repair")
        case("window kept running", lambda: expect(window.poll(), None))
        case("remove", app, "--uninstall", installed)
        case("nothing registered", registered, False)
        case("no rules remain", lambda: expect(rules(), 0))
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
    with upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
    finish()
