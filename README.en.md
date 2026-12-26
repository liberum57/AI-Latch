# AI-TUN-Guard

**Codex, ChatGPT, Claude, Gemini and Antigravity can only connect through the Clash virtual adapter. When Clash stops, they go offline instead of connecting directly. Other software is unaffected.**

[中文](README.md) · [Architecture (Chinese)](docs/ARCHITECTURE.md) · [Validation (Chinese)](docs/VALIDATION.md)

> Checked automatically on disposable Windows machines, including the current official applications without an account. Long signed-in use, sleep and network changes are still being validated in daily use.

- One native service that starts with Windows, about 2.3 MiB working set. No window needs to stay open.
- Protects whole installation folders, so updates and renamed helpers are covered before they first run.
- Uses the virtual adapter Clash already has. No change to Clash settings or scripts, no extra adapter, no routing change.
- No driver, no second proxy core, no telemetry.

**Requirements**: 64-bit Windows 11 24H2 or later, and Clash Verge Rev or another client with a Mihomo core, with Tun Mode on.

**Use**: download `AI-TUN-Guard.exe` from [Releases](https://github.com/liberum57/AI-TUN-Guard/releases/latest), open it, choose Install. Once the window shows Protected, close it. If it shows Blocked, open Clash Verge and turn on Tun Mode. To upgrade, open the newer file and choose Update. Do not uninstall first. A version that does not start is rolled back.

**Repair or remove without the window**, in an administrator terminal:

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" repair
```

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" uninstall
```

**Not covered**: direct connections made by Clash itself. In Direct mode, or when a rule sends a site to DIRECT, traffic still enters the virtual adapter and Clash then connects directly, so do not switch to Direct while using these applications. Also not covered: browsers, and shared programs such as Git, Python or Node installed elsewhere, even when an AI application starts them. Name lookups are sent by the Windows DNS service and may reach the system resolver while the proxy is down. Protected applications cannot bypass the adapter to reach local network devices. Loopback and local proxy ports are unaffected. Only Mihomo adapters are recognised: with the TUN of another core the applications stay offline.
