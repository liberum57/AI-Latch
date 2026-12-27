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
import time
import urllib.request

from Core import prepare, ROOT
from Product import APP, CLIENT, INSTALLED, breaking, gone, guard, pid, retry, status, until
import Common
from Common import Wire, case, denied, expect, finish, rules, upstreams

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


START = os.getenv("GUARD_UPGRADE_FROM", "")  # version to start with, empty for this one


def earlier():
    if START == "1.0.0":
        return release_package()
    return ROOT / "earlier" / "AI-TUN-Guard.exe" if START else None  # 1.1.0 is built from its own commit


def update_button(same, published=False):
    """A newer package offers the update in its window, and one click performs it."""
    # Up to 1.1 the removal button was on the first page.
    until(lambda: {"Settings", "Uninstall"} & set(buttons(same)), "window of the installed version")
    if any(text.startswith("Update to") for text in buttons(same)):
        raise RuntimeError("Offers an update to the same version")
    version, old = status()["version"], pid()
    if published:
        expect(version, START)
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
        # Success has no message of its own: the offer goes away and the normal control returns.
        until(lambda: "Pause protection" in buttons(package), "window after the update")
        expect(any(text.startswith("Update to") for text in buttons(package)), False)
    finally:
        package.kill()


def failed_update():
    """A package whose service cannot start. Window and service must both return."""
    files = [INSTALLED / name for name in ("AI-TUN-Guard.exe", "AITunGuard.exe")]
    before = [file.read_bytes() for file in files]
    app("--install", ROOT / "broken" / "AI-TUN-Guard.exe", 1)
    until(lambda: status().get("state") == "protected", "rollback to protected")
    expect([file.read_bytes() == data for file, data in zip(files, before)], [True, True])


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

    published, old = bool(START), earlier()
    case("install the package", app, "--install", old)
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
            case(f"one-click upgrade from {START} with its window open", update_button, window, True)
        else:
            case("upgrade with the window open", app, "--install")
        case("the copy kept by older versions is gone", lambda: expect(saved.exists(), False))
        case("after the upgrade: protected", until, lambda: status().get("state") == "protected", "upgrade to protected")
        if not published:
            case("a newer package updates with one click", update_button, window)
        case("a failed update returns window and service", failed_update)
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
    if published:
        renewal(old)


def renewal(old):
    """Every rule has another key in this version, so all of them are replaced at once. Watched on the wire."""
    wire, token, key = Wire(), secrets.token_hex(24), KEY.replace("AITunGuard", "GuardCustom")
    custom = Path("C:/GuardCustom/Antigravity") / CLIENT.name
    custom.parent.mkdir(parents=True)
    shutil.copyfile(CLIENT, custom)
    core = Common.core(token)

    def fresh():
        app("--uninstall", INSTALLED / "AI-TUN-Guard.exe")
        app("--install", old)
        until(lambda: status().get("state") == "protected", f"{START} protected", 40)

    def replace():
        """The proxy dies in the middle of it."""
        with subprocess.Popen([str(ROOT / "AI-TUN-Guard.exe"), "--install"]) as setup:
            time.sleep(0.7)
            core.kill()
            core.wait(timeout=10)
            expect(setup.wait(timeout=120), 0)

    try:
        app("--install", old)
        until(lambda: status().get("state") == "protected", f"{START} protected", 40)
        before = status()["filters"]
        for value, data in (("DisplayName", "Antigravity"), ("InstallLocation", str(custom.parent))):
            subprocess.run(["reg", "add", key, "/v", value, "/d", data, "/f"], check=True, capture_output=True, timeout=10)
        until(lambda: status().get("filters", 0) > before, f"{START} covers the folder", 75)
        # From here on only the old rules know this folder, as after its user signed out.
        subprocess.run(["sc.exe", "stop", "AITunGuard"], check=True, timeout=20, capture_output=True)
        until(lambda: pid() == 0, "old service stopped")
        subprocess.run(["reg", "delete", key, "/f"], check=True, capture_output=True, timeout=10)
        breaking(f"upgrade from {START}", wire, lambda: app("--install"))
        case("upgraded: protected", until, lambda: status().get("state") == "protected", "upgrade to protected")
        case("upgraded: no old rule is left", lambda: expect(rules(), status()["filters"]))
        case("upgraded: proxy", retry, CLIENT)
        case("upgraded: physical address refused", denied, wire, CLIENT, "tcp-bound")
        case("upgraded: a folder known only to the old rules", denied, wire, custom, "tcp-bound")

        fresh()
        breaking(f"upgrade from {START} while the proxy dies", wire, replace)
        case("upgraded without a proxy: waiting", until, lambda: status().get("state") == "waiting", "upgrade to waiting")
        case("upgraded without a proxy: offline", denied, wire, CLIENT)
        core = Common.core(token)
        case("proxy back: protected", until, lambda: status().get("state") == "protected", "proxy to protected", 40)

        if START != "1.0.0":  # had no such choices
            fresh()
            app("--auto-off", INSTALLED / "AI-TUN-Guard.exe")
            app("--pause", INSTALLED / "AI-TUN-Guard.exe")
            app("--install")
            case("upgrade keeps a pause and manual startup", lambda: expect(
                (status()["state"], rules(), pid(), Common.shell("(Get-Service AITunGuard).StartType")), ("paused", 0, 0, "Manual")))
            app("--resume")
            case("resumed: protected", until, lambda: status().get("state") == "protected", "resume")
            case("resumed: proxy", retry, CLIENT)
        app("--uninstall", INSTALLED / "AI-TUN-Guard.exe")
        case("removed again: no rules", lambda: expect(rules(), 0))
    finally:
        core.kill()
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
