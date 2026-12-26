"""Service integration with the pinned test backend, no real traffic or subscription."""
from pathlib import Path
import hashlib
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import Core


def test(root):
    if (os.environ.get("GUARD_SERVICE_LAB") != "1" or
            root.parent != Path(os.environ["ProgramFiles"]).resolve() or
            not re.fullmatch(r"GuardLab-[0-9a-f]{32}", root.name)):
        raise RuntimeError("Unexpected lab directory")
    Core.prepare()
    proxy = root / "GuardLabProxy.exe"
    client = root / "GuardTestClient.exe"
    source = Core.ROOT / "GuardLabCore.exe"
    shutil.copyfile(source, proxy)
    if hashlib.sha256(source.read_bytes()).digest() != hashlib.sha256(proxy.read_bytes()).digest():
        raise RuntimeError("Backend staging failed")
    token = secrets.token_hex(24)
    (root / "config.yaml").write_text(f"""mixed-port: 38650
allow-lan: false
external-controller: 127.0.0.1:38653
secret: "{token}"
mode: rule
ipv6: true
proxies:
  - {{name: TestNode, type: http, server: 127.0.0.1, port: 38651}}
listeners:
  - {{name: GuardEntry, type: mixed, listen: 127.0.0.1, port: 38654, proxy: TestNode}}
rules:
  - MATCH,REJECT
""", encoding="ascii")
    with socket.create_server(Core.UP) as upstream, socket.create_server(Core.TARGETS[0]) as direct:
        Core.listeners = {Core.UP: upstream, Core.TARGETS[0]: direct}
        for mode in ("rule", "direct"):
            with subprocess.Popen([str(proxy), "-d", str(root)]) as backend:
                try:
                    for _ in range(100):
                        if backend.poll() is not None:
                            raise RuntimeError("Backend stopped")
                        try:
                            socket.create_connection(Core.IN, 0.2).close()
                            break
                        except OSError:
                            time.sleep(0.1)
                    Core.switch(token, mode)
                    # Wait for client authorization, without assuming a fixed polling interval.
                    for _ in range(40):
                        result = subprocess.run([str(client), "ingress", "pass", "dedicated"], timeout=4)
                        if result.returncode == 0:
                            break
                        time.sleep(0.25)
                    else:
                        raise RuntimeError("No recovery")
                    Core.ingress(client, "block")
                    with Core.flow(client, "pin") as flow:
                        Core.marker(flow, b"Q", True)
                        Core.downlink(flow, b"q", True)
                    print("SERVICE real proxy round trip", mode, flush=True)
                finally:
                    if backend.poll() is None:
                        backend.terminate()
            for _ in range(30):
                result = subprocess.run([str(client), "probe", "38654"], timeout=4)
                if result.returncode == 1:
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("Hold not reinstated")


if __name__ == "__main__":
    test(Path(sys.argv[1]).resolve())
