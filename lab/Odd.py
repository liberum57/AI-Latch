"""Unusual surroundings: another VPN, routes around the proxy, a reset firewall, redirected
folders, a new Windows user, updates in a race and heavy load. Hosted disposable machines only.
"""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time

import Common
from Common import ADAPTER, ADDRESS, Wire, case, expect, rules, shell, watched
from Core import ROOT, prepare
from Network import AI, NAME, ORDINARY, Upstream, core, offline, once, online, protected
from Product import APP, CLIENT, CONTROL, INSTALLED, guard, pid, status, until


def refused(wire, exe=CLIENT):
    """Offline by name and by address, and silent on the physical adapter."""
    wire.expect(exe, False)
    offline(exe)


def cpu():
    return float(shell(f"(Get-Process -Id {pid()}).TotalProcessorTime.TotalMilliseconds").replace(",", "."))


def load(label, exe, host, port, count):
    before = cpu()
    line = subprocess.check_output([str(exe), "storm", host, str(port), str(count)], text=True, timeout=90).strip()
    print(f"LOAD {label}: {line}, service CPU {cpu() - before:.0f} ms", flush=True)
    word = line.split()
    return dict(zip(word[::2], map(int, word[1::2])))


def second_vpn(token):
    """A second core with a more specific route, so it wins over the first one."""
    folder = ROOT / "other"
    folder.mkdir()
    (folder / "config.yaml").write_text(f"""external-controller: 127.0.0.1:38654
secret: "{token}"
mode: direct
log-level: warning
dns: {{enable: false, fake-ip-range: 198.19.0.1/16}}
tun:
  enable: true
  device: OtherVPN
  stack: mixed
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  route-address: [192.0.2.0/25]
  inet4-address: [198.19.0.1/30]
""", encoding="ascii")
    return subprocess.Popen([str(ROOT / "mihomo.exe"), "-d", str(folder)])


def redirected(wire):
    """Windows resolves these before the rules see a path. Every spelling is the same program."""
    link = Path(os.environ["RUNNER_TEMP"]) / "alias"
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(APP)], check=True, capture_output=True, timeout=10)
    subprocess.run(["subst.exe", "X:", str(APP)], check=True, timeout=10)
    try:
        for exe in (link / "app-1.0" / CLIENT.name, Path("X:/app-1.0") / CLIENT.name, Path(str(CLIENT).upper()),
                    Path("\\\\?\\" + str(CLIENT))):
            print("PATH", exe, flush=True)
            refused(wire, exe)
    finally:
        subprocess.run(["subst.exe", "X:", "/D"], timeout=10)
        link.rmdir()


def shared(wire):
    """Known limit: started from a network share, or copied elsewhere, it is another program to Windows."""
    wire.expect(Path("\\\\localhost\\" + str(CLIENT).replace(":", "$")), True)


def new_user(wire):
    """Another Windows account signs in for the first time and has its own copy."""
    word = "Lab-" + secrets.token_hex(12) + "!"
    before = status().get("filters", 0)
    shell(f"$p=ConvertTo-SecureString '{word}' -AsPlainText -Force; New-LocalUser labuser -Password $p | Out-Null; "
          "$c=New-Object Management.Automation.PSCredential('labuser',$p); "
          "Start-Process cmd.exe '/c exit' -Credential $c -LoadUserProfile -WorkingDirectory C:\\ -Wait")
    home = Path(shell("(Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*labuser*').LocalPath"))
    until(lambda: status().get("filters", 0) > before, "rules for a new Windows user", 75)
    exe = home / "AppData/Local/Google/Gemini/app-1.0" / CLIENT.name
    exe.parent.mkdir(parents=True)
    shutil.copyfile(CLIENT, exe)
    refused(wire, exe)


def updates(wire):
    """Every attempt is a version that did not exist a moment ago."""
    def command(turn):
        exe = APP / f"app-9.{turn}.{secrets.token_hex(3)}" / f"helper-{turn}.exe"
        exe.parent.mkdir()
        shutil.copyfile(CLIENT, exe)
        return [str(exe), "plain", "udp" if turn % 2 else "tcp", "4"]
    with watched("new versions started at once", wire, command):
        time.sleep(12)


def main():
    wire = Wire()
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    guard("install")
    # Without a proxy core first: whatever gets out here is a leak.
    case("no core: application offline", refused, wire)
    case("no core: other spellings of the same path", redirected, wire)
    case("known limit: started through a network share", shared, wire)
    case("no core: new versions in a race", updates, wire)
    case("no core: a new Windows user", new_user, wire)
    result = load("refused", CLIENT, ADDRESS, AI, 3000)
    case("no core: 3000 attempts are all refused", lambda: expect((result["ok"], result["refused"]), (0, 3000)))
    shell("netsh advfirewall set allprofiles state off | Out-Null")
    case("Windows Firewall off: application offline", refused, wire)
    shell("netsh advfirewall reset | Out-Null")
    case("Windows Firewall reset: application offline", refused, wire)
    case("Windows Firewall reset: ordinary program connects", wire.expect, CONTROL, True)
    case("Windows Firewall reset: every rule remains", lambda: expect(rules(), status().get("filters")))

    node, token = Upstream(38657), secrets.token_hex(24)
    proc, other = core(token), None
    try:
        case("core noticed", protected, "core start to protected")
        case("proxy", once, CLIENT, NAME, AI, node, NAME)
        result = load("through the proxy", CLIENT, NAME, AI, 1000)
        case("1000 connections through the proxy", lambda: expect(result["ok"], 1000))
        load("ordinary program for comparison", CONTROL, NAME, ORDINARY, 1000)
        case("still protected after the load", protected, "after load", 5)

        gateway = shell("$r=Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Where-Object { $_.InterfaceAlias -ne "
                        f"'{ADAPTER}' }} | Sort-Object RouteMetric | Select-Object -First 1; \"$($r.ifIndex) $($r.NextHop)\"").split()
        shell(f"New-NetRoute -InterfaceIndex {gateway[0]} -DestinationPrefix {ADDRESS}/32 -NextHop {gateway[1]} "
              "-PolicyStore ActiveStore | Out-Null")
        # Strict routing of the core blocks nothing here, so an ordinary program shows the way out exists.
        case("control: a route around the proxy works for an ordinary program", wire.expect, CONTROL, True)
        case("a route around the proxy: application stays inside", wire.expect, CLIENT, False)
        shell(f"Remove-NetRoute -InterfaceIndex {gateway[0]} -DestinationPrefix {ADDRESS}/32 -Confirm:$false")
        case("route removed: proxy", once, CLIENT, ADDRESS, AI, node, ADDRESS)

        def join():
            nonlocal other
            other = second_vpn(token)
            until(lambda: shell("(Get-NetAdapter -Name OtherVPN -ErrorAction SilentlyContinue).Status") == "Up", "second VPN", 40)
            time.sleep(4)
        case("a second VPN appears: nothing escapes", lambda: escaped(wire, join))
        case("a second VPN: application offline", offline)
        case("a second VPN: reported as waiting", lambda: expect(status().get("state"), "waiting"))
        other.kill()
        other.wait(timeout=10)
        case("second VPN gone: protected", protected, "second VPN gone to protected")
        case("second VPN gone: proxy", once, CLIENT, NAME, AI, node, NAME)

        subprocess.run(["sc.exe", "stop", "AITunGuard"], check=True, timeout=20, capture_output=True)

        def renew():
            nonlocal proc
            proc.kill()
            proc.wait(timeout=10)
            proc = core(token)
            until(lambda: shell(f"(Get-NetAdapter -Name {ADAPTER} -ErrorAction SilentlyContinue).Status") == "Up", "adapter", 40)
            time.sleep(3)
        case("Clash restarts while the service is stopped: nothing escapes", lambda: escaped(wire, renew))
        subprocess.run(["sc.exe", "start", "AITunGuard"], check=True, timeout=20, capture_output=True)
        case("service started again: protected", protected, "service start to protected")
        case("service started again: proxy", once, CLIENT, NAME, AI, node, NAME)
        case("ordinary direct access works", online)
    finally:
        for item in (proc, other):
            if item:
                item.kill()
                item.wait(timeout=10)


def escaped(wire, action):
    with watched("event", wire, lambda n: [str(CLIENT), "talk", NAME if n % 2 else ADDRESS, str(AI)]):
        action()


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Odd" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    try:
        main()
    finally:
        guard("uninstall", ok=False)
    Common.finish()
