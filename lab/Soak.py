"""Long idle measurement of the installed service: 5 minutes to settle, then 30 minutes of samples."""
import ctypes
from ctypes import wintypes
import os
import secrets
import shutil
import subprocess
import time

from Core import prepare
from Product import APP, CLIENT, INSTALLED, guard, pid, retry, status, until
import Steer


class Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(name, ctypes.c_size_t) for name in (
        "peak_set", "set", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private", "private_set")] + [
        ("shared", ctypes.c_uint64)]


kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD]
kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
kernel.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]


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
            "cpu ms": (times[2].value + times[3].value) / 1e4}


def main():
    CLIENT.parent.mkdir(parents=True)
    shutil.copyfile("GuardTestClient.exe", CLIENT)
    guard("install")
    core = Steer.core(secrets.token_hex(24), "AI-Guard", "mihomo.exe")
    try:
        until(lambda: status().get("state") == "protected", "core to protected", 40)
        retry(CLIENT)
        first = pid()
        process = kernel.OpenProcess(0x1000 | 0x0010, False, first)
        time.sleep(300)
        rows, end = [], time.monotonic() + 1800
        while time.monotonic() < end:
            rows.append(sample(process))
            time.sleep(10)
        for name in rows[0]:
            values = sorted(row[name] for row in rows)
            print(f"SOAK {name}: first {rows[0][name]:.2f}, median {values[len(values) // 2]:.2f}, "
                  f"P95 {values[int(len(values) * .95)]:.2f}, max {values[-1]:.2f}, last {rows[-1][name]:.2f}", flush=True)
        print("SOAK samples", len(rows), "status", status(), flush=True)
        if pid() != first or status().get("state") != "protected":
            raise RuntimeError("The service did not stay up")
        retry(CLIENT)
    finally:
        core.terminate()
        core.wait(timeout=10)


if __name__ == "__main__":
    if os.environ.get("GUARD_PRODUCT_LAB") != "Soak" or INSTALLED.exists() or APP.exists():
        raise SystemExit("Only for a fresh disposable CI machine")
    prepare()
    shutil.copyfile("GuardLabCore.exe", "mihomo.exe")
    with Steer.upstreams():
        try:
            main()
        finally:
            guard("uninstall", ok=False)
