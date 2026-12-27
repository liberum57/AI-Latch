"""Long idle measurement: 5 minutes to settle, then 30 minutes of samples. The service decides the
result. The window and the optional reminder are measured beside it, each as its own process."""
import ctypes
from ctypes import wintypes
import os
import secrets
import shutil
import subprocess
import time

from Core import prepare
from Product import APP, CLIENT, INSTALLED, guard, pid, retry, status, until
from Setup import app
import Common


class Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(name, ctypes.c_size_t) for name in (
        "peak_set", "set", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private", "private_set")] + [
        ("shared", ctypes.c_uint64)]


kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD]
kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
kernel.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
user = ctypes.WinDLL("user32")
user.GetGuiResources.argtypes = [wintypes.HANDLE, wintypes.DWORD]
START = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"


def sample(process):
    memory = Memory(cb=ctypes.sizeof(Memory))
    times = [ctypes.c_uint64() for _ in range(4)]
    handles = wintypes.DWORD()
    if not (kernel.K32GetProcessMemoryInfo(process, ctypes.byref(memory), memory.cb)
            and kernel.GetProcessTimes(process, *map(ctypes.byref, times))
            and kernel.GetProcessHandleCount(process, ctypes.byref(handles))):
        raise ctypes.WinError(ctypes.get_last_error())
    return {"private working set MiB": memory.private_set / 2**20, "working set MiB": memory.set / 2**20,
            "commit MiB": memory.private / 2**20, "handles": handles.value,
            "GDI objects": user.GetGuiResources(process, 0),
            "cpu ms": (times[2].value + times[3].value) / 1e4}


def main():
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    app("--install")
    window = INSTALLED / "AI-TUN-Guard.exe"
    subprocess.run(["reg", "add", START, "/v", "AI-TUN-Guard", "/d", f'"{window}" --watch', "/f"], check=True, timeout=10)
    others = {"window": subprocess.Popen([str(window)]), "reminder": subprocess.Popen([str(window), "--watch"])}
    core = Common.core(secrets.token_hex(24))
    try:
        until(lambda: status().get("state") == "protected", "core to protected", 40)
        retry(CLIENT)
        first = pid()
        processes = {name: kernel.OpenProcess(0x0400 | 0x0010, False, number) for name, number in
                     [("service", first)] + [(name, other.pid) for name, other in others.items()]}
        time.sleep(300)
        rows, end = {name: [] for name in processes}, time.monotonic() + 1800
        while time.monotonic() < end:
            for name, process in processes.items():
                rows[name].append(sample(process))
            time.sleep(10)
        for who, name in ((who, name) for who in rows for name in rows[who][0]):
            values = sorted(row[name] for row in rows[who])
            print(f"SOAK {who}, {name}: first {rows[who][0][name]:.2f}, median {values[len(values) // 2]:.2f}, "
                  f"P95 {values[int(len(values) * .95)]:.2f}, max {values[-1]:.2f}, last {rows[who][-1][name]:.2f}", flush=True)
        print("SOAK samples", len(rows["service"]), "status", status(), flush=True)
        if pid() != first or status().get("state") != "protected":
            raise RuntimeError("The service did not stay up")
        retry(CLIENT)
        subprocess.run(["reg", "delete", START, "/v", "AI-TUN-Guard", "/f"], check=True, timeout=10)
        until(lambda: others["reminder"].poll() is not None, "reminder switched off to gone", 15)
    finally:
        for other in others.values():
            other.kill()
        core.terminate()
        core.wait(timeout=10)


if __name__ == "__main__":
    if os.environ.get("GUARD_LAB") != "Soak" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with Common.upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
