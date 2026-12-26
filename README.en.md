# AI-TUN-Guard

**Codex, ChatGPT, Claude, Gemini and Antigravity can only connect through your proxy. When the proxy stops, they go offline instead of connecting directly. Other software is unaffected.**

[中文](README.md) · [Architecture (Chinese)](docs/ARCHITECTURE.md) · [Validation (Chinese)](docs/VALIDATION.md)

> 0.2.0 is a test release. It passes automated checks on disposable Windows machines. It has not been validated with the real applications, real proxy nodes or a daily-use computer.

- One native service that starts with Windows, about 3.3 MiB working set. No window needs to stay open.
- Protects whole installation folders, so updates and renamed helpers are covered before they first run.
- The applications need no proxy setting. Switching the core to Direct mode does not change their exit.
- No driver, no second proxy core, no change to the system routing table, no telemetry.

**Requirements**: 64-bit Windows 11 24H2 or later, and Clash Verge Rev or another client with a Mihomo core running with administrator or service rights.

**Use**: open `AI-TUN-Guard.exe`, choose Install, then Set up the entry and paste the script into Global Extend Script in Clash Verge. Once the window shows Protected, close it. To upgrade, open the newer file and install again. A version that does not start is rolled back.

**Repair or remove without the window**, in an administrator terminal:

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" repair
```

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" uninstall
```

**Not covered**: browsers, and shared programs such as Git, Python or Node installed elsewhere, even when an AI application starts them. Name lookups are sent by the Windows DNS service and may reach the system resolver while the proxy is down. Protected applications also reach local network devices only through the proxy, so those usually fail. Loopback is unaffected.
