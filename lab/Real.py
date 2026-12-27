"""Current official applications, installed the official way and not signed in.

Windows audits every connection decision with the program that asked for it, so attempts that
were refused are counted too. Beside the proxy, everything these programs send ends at a local
mock. Only the control run at the start reaches the real services, without an account.
"""
from collections import Counter
import contextlib
import datetime
import ipaddress
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time
import xml.etree.ElementTree as xml

import Common
from Common import case, expect, rules, shell
from Core import prepare
from Network import Upstream, core, protected
from Product import APP, INSTALLED, guard, pid, status, until

LOCAL, NPM = Path(os.environ["LOCALAPPDATA"]), Path(os.environ["APPDATA"]) / "npm"
APPS = {  # name: folders, command
    "Claude desktop": ([LOCAL / "AnthropicClaude"], [LOCAL / "AnthropicClaude" / "claude.exe"]),
    "Claude Code": ([NPM / "node_modules/@anthropic-ai"], [NPM / "claude.cmd", "-p", "hi"]),
    "Codex CLI": ([NPM / "node_modules/@openai"], [NPM / "codex.cmd", "exec", "--skip-git-repo-check", "hi"]),
    "Antigravity": ([LOCAL / "Programs/antigravity", LOCAL / "antigravity-updater"],
                    [LOCAL / "Programs/antigravity/Antigravity.exe"]),
    "ChatGPT and Codex from the Store": (["OpenAI.Codex", LOCAL / "OpenAI", Path.home() / ".codex"],
                                         [LOCAL / "Microsoft/WindowsApps/chatgpt-desktop.exe"]),
    "ChatGPT classic from the Store": (["OpenAI.ChatGPT-Desktop"], [LOCAL / "Microsoft/WindowsApps/chatgpt-classic.exe"]),
}
# Installed only to see where the files land.
PACKAGES = LOCAL / "Microsoft/WinGet/Packages"
PORTABLE = {"Codex CLI by winget": "OpenAI.Codex", "Claude Code by winget": "Anthropic.ClaudeCode"}
ENV = {**os.environ, "ANTHROPIC_API_KEY": "not-a-key", "OPENAI_API_KEY": "not-a-key", "CODEX_API_KEY": "not-a-key"}


def install():
    npm = subprocess.Popen(["cmd.exe", "/d", "/c", "npm", "install", "-g", "--prefix", str(NPM), "@openai/codex",
                            "@anthropic-ai/claude-code"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for name in ("Anthropic.Claude", "Google.Antigravity", *PORTABLE.values(), "9PLM9XGG6VKS", "9NT1R1C2HH7J"):
        source = "winget" if "." in name else "msstore"
        done = subprocess.run(["winget", "install", "--id", name, "--exact", "--source", source, "--silent",
                               "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"],
                              stdout=subprocess.DEVNULL, timeout=240)
        print("APP", name, "installer exit", done.returncode, flush=True)
    print("APP npm exit", npm.wait(timeout=200), flush=True)
    for name, (folders, _) in APPS.items():  # a Store package has its version in the folder name
        if isinstance(folders[0], str):
            folders[0] = Path(shell(f"(Get-AppxPackage {folders[0]}).InstallLocation") or "C:/missing/package")
            print("APP", name, folders[0], flush=True)
    stop()  # installers start what they installed


def owner(path):
    path = path.lower().replace("/", "\\")
    for name, (folders, _) in APPS.items():
        if any(str(folder).lower().replace("/", "\\")[2:] + "\\" in path for folder in folders):
            return name


def stop():
    folders = [str(folder).replace("/", "\\") for name in APPS for folder in APPS[name][0]]
    test = " -or ".join(f"$_.Path -like '{folder}\\*'" for folder in folders)
    shell(f"Get-Process | Where-Object {{ {test} }} | Stop-Process -Force -ErrorAction SilentlyContinue; exit 0")


def start():
    for name, (_, command) in APPS.items():
        with contextlib.suppress(OSError):
            shell_script = str(command[0]).endswith(".cmd")
            subprocess.Popen((["cmd.exe", "/d", "/c"] if shell_script else []) + [str(part) for part in command],
                             env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def helpers():
    """Programs these applications start from somewhere else. Nothing protects those."""
    rows = shell("Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)|$($_.ParentProcessId)|$($_.ExecutablePath)\" }")
    tree = {int(row.split("|")[0]): (int(row.split("|")[1]), row.split("|")[2]) for row in rows.splitlines() if row.count("|") == 2}
    found = {}
    for pid, (parent, path) in tree.items():
        for _ in range(12):
            if owner(path or "") or parent not in tree or parent == pid:
                break
            if name := owner(tree[parent][1]):
                found[pid] = (name, path)
                break
            parent = tree[parent][0]
    return found


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def kind(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    family = f"IPv{ip.version}"
    if ip.is_multicast:
        return family + " multicast"
    if address.startswith("198.18."):
        return family + " proxy"
    return family + (" local" if ip.is_private or ip.is_link_local else " public")


def decisions(since, extra):
    """Outbound decisions per application: refused, through the proxy adapter, or anywhere else."""
    time.sleep(1.5)
    query = ("*[System[(EventID=5156 or EventID=5157) and TimeCreated[@SystemTime>='"
             + since.strftime("%Y-%m-%dT%H:%M:%S.%f000Z") + "']]]")
    text = subprocess.run(["wevtutil.exe", "qe", "Security", "/q:" + query, "/f:xml", "/e:all"], capture_output=True, timeout=60)
    root = xml.fromstring(text.stdout.decode("mbcs", "replace"))
    out, direct, refused = {name: Counter() for name in APPS}, set(), Counter()
    space = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    for event in root.iter(space + "Event"):
        code = event.find(f"{space}System/{space}EventID").text
        data = {item.get("Name"): item.text or "" for item in event.iter(space + "Data")}
        if data["Direction"] != "%%14593" or data["DestAddress"].startswith("127.") or data["DestAddress"] == "::1":
            continue
        name = owner(data["Application"])
        helper = extra.get(int(data["ProcessID"]))
        if not name and not helper:
            continue
        way = "refused" if code == "5157" else "proxy" if data["SourceAddress"].startswith("198.18.") else "direct"
        what = (data["Application"].rsplit("\\", 1)[-1], {"6": "tcp", "17": "udp"}.get(data["Protocol"], data["Protocol"]),
                data["DestPort"], "from " + kind(data["SourceAddress"]), "to " + kind(data["DestAddress"]))
        if not name:
            out[helper[0]]["helper " + way] += 1
            print("NET helper", helper[0], way, *what, flush=True)
            continue
        out[name][way] += 1
        if "\\windowsapps\\openai." in data["Application"].lower():  # not the copies it keeps elsewhere
            out[name]["package " + way] += 1
        if way == "refused":
            refused[(name, *what)] += 1
        if way == "direct":
            direct.add((name, data["Application"].rsplit("\\", 1)[-1], data["Protocol"], data["DestPort"]))
    return out, direct, refused


def phase(label, seconds, action=None, launch=True, since=None):
    if launch:
        stop()
    since, extra = since or now(), {}
    if launch:
        start()
    if action:
        action()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        extra.update(helpers())
        time.sleep(1)
    out, direct, refused = decisions(since, extra)
    for name, count in out.items():
        print(f"NET {label} | {name}: {dict(count)}", flush=True)
    for name, path in sorted(set(extra.values())):
        print(f"APP {label} | {name} started {path}", flush=True)
    for what, count in refused.most_common(40):
        print(f"NET {label} | refused {count} x", *what, flush=True)
    if direct:
        print(f"NET {label} | direct: {sorted(direct)}", flush=True)
    return out


def judge(label, out, needed, forbidden=("direct",)):
    for name, count in out.items():
        def check(name=name, count=count):
            if not count[needed] or any(count[way] for way in forbidden):
                raise RuntimeError(str(dict(count)))
        case(f"{label}: {name}", check)


def identity():
    """The package rules on their own. Without the folder rules, only Store applications may stay offline."""
    subprocess.run(["sc.exe", "stop", "AITunGuard"], check=True, timeout=20, capture_output=True)
    until(lambda: pid() == 0, "service stop, so that it does not repair")
    try:
        expect(rules("folders") > 0, True)
        expect((rules(), rules("packages")), (12, 12))
        out = phase("package rules only", 20)
    finally:
        guard("resume")
    until(lambda: status().get("state") == "waiting", "folder rules restored")
    expect(rules() > 12, True)
    # Without this, a refusal could still come from a folder rule.
    case("package rules only: an application without a package connects directly",
         lambda: expect(out["Antigravity"]["direct"] + out["Claude desktop"]["direct"] > 0, True))
    for name in ("ChatGPT and Codex from the Store", "ChatGPT classic from the Store"):
        case(f"package rules only, still refused: {name}",
             lambda name=name: expect((out[name]["package refused"] > 0, out[name]["package direct"]), (True, 0)))


def covered(name, folders):
    files = [str(file) for folder in folders for file in Path(folder).rglob("*.exe")]
    if not files:
        raise RuntimeError("Not installed")
    print(f"APP {name}: first {files[0]}", flush=True)
    for at in range(0, len(files), 40):
        guard("plan", *files[at:at + 40])
    print(f"APP {name}: {len(files)} programs covered", flush=True)


def main():
    install()
    subprocess.run(["auditpol.exe", "/set", "/subcategory:Filtering Platform Connection", "/success:enable",
                    "/failure:enable"], check=True, timeout=20, stdout=subprocess.DEVNULL)
    subprocess.run(["wevtutil.exe", "sl", "Security", "/ms:268435456"], check=True, timeout=20)
    for name, (folders, _) in APPS.items():
        case(f"every program is covered: {name}", covered, name, folders)
    for name, package in PORTABLE.items():
        case(f"every program is covered: {name}", covered, name, PACKAGES.glob(package + "_*"))
    judge("control without the product, connects directly", phase("control", 20), "direct", ())

    guard("install")
    judge("no Clash, only refusals", phase("no core", 20), "refused", ("direct", "proxy"))
    case("package rules on their own", identity)

    node, token = Upstream(38657), secrets.token_hex(24)
    ways = "".join(f"\n  - PROCESS-PATH-REGEX,(?i).*{word}.*,LabNode" for word in ("anthropic", "openai", "antigravity"))
    proc = core(token, ways)
    try:
        case("core noticed", protected, "core start to protected")
        time.sleep(3)
        judge("Clash running, only through the proxy", phase("core", 25), "proxy")
        print("NET names at the node", Counter(host for host, _ in node.seen).most_common(25), flush=True)

        def crash():
            proc.kill()
            proc.wait(timeout=10)
        out = phase("core killed under running applications", 20, crash, launch=False)
        case("Clash killed under running applications: nothing direct",
             lambda: Common.expect({name: count["direct"] for name, count in out.items()}, dict.fromkeys(APPS, 0)))
        # Start the audit before restarting the core. An app may reconnect
        # immediately, including during the three seconds allowed for startup.
        recovery = now()
        proc = core(token, ways)
        case("core back", protected, "core restart to protected")
        time.sleep(3)
        out = phase("core back, applications kept running", 25, launch=False, since=recovery)
        expected = ("Claude desktop", "Antigravity", "ChatGPT and Codex from the Store")
        if any(not out[name]["proxy"] for name in expected):
            # A silent client may be backing off. Leave it running and retain
            # the original direct-connection evidence across the entire wait.
            later = phase("extended reconnect window", 45, launch=False, since=recovery)
            for name in out:
                out[name] |= later[name]
        for name in expected:
            case(f"Clash back, reconnects by itself: {name}",
                 lambda name=name: Common.expect(out[name]["proxy"] > 0, True))
        case("Clash back: nothing direct",
             lambda: Common.expect({name: count["direct"] for name, count in out.items()}, dict.fromkeys(APPS, 0)))
    finally:
        proc.kill()
        proc.wait(timeout=10)
        stop()


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Real" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    try:
        main()
    finally:
        guard("uninstall", ok=False)
    Common.finish()
