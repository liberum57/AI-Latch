"""Throughput and connection time of the dedicated entry for each stack and packet size."""
import os
import secrets
import shutil
import statistics
import subprocess
import time

from Core import ROOT, prepare
import Network
from Network import ADDRESS, AI, ORDINARY, Upstream, once, protected, talk, answer
from Product import APP, CLIENT, INSTALLED, guard


def measure(label, exe, port):
    speeds = [int(subprocess.check_output([str(exe), "pull", ADDRESS, str(port), "200"], text=True, timeout=60)
                  .split()[0].replace(",", "")) for _ in range(3)]
    delays = []
    for _ in range(12):
        start = time.perf_counter()
        with talk(exe, ADDRESS, port) as proc:
            answer(proc)
            delays.append((time.perf_counter() - start) * 1000)
            proc.stdin.close()
    print(f"SPEED {label}: {speeds} MiB/s, process start to first answer {statistics.median(delays):.0f} ms", flush=True)


def main():
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    node, _ = Upstream(38657), Upstream(38658)
    guard("install")
    for stack in ("gvisor", "mixed", "system"):
        for mtu in (1500, 9000):
            core = Network.core(secrets.token_hex(24), stack, mtu)
            try:
                protected("ready")
                once(CLIENT, ADDRESS, AI, node, ADDRESS)
                measure(f"{stack} {mtu} dedicated", CLIENT, AI)
                if stack == "gvisor":
                    measure(f"{stack} {mtu} shared path", ROOT / "Control.exe", ORDINARY)
            except Exception as error:  # noqa: BLE001 - compare all settings
                print("SPEED", stack, mtu, "FAILED", error, flush=True)
            finally:
                core.kill()
                core.wait(timeout=10)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Speed" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    try:
        main()
    finally:
        guard("uninstall", ok=False)
