# AI-TUN-Guard

**Codex, ChatGPT, Claude, Gemini and Antigravity can only connect through the Clash virtual adapter. When Clash stops, they go offline instead of connecting directly. Other software is unaffected.**

[中文](README.md) · [Architecture (Chinese)](docs/ARCHITECTURE.md) · [Validation (Chinese)](docs/VALIDATION.md)

> Checked automatically on disposable Windows machines, including the current official applications without an account. Long signed-in use, sleep and network changes are still being validated in daily use.

- One native service starts with Windows by default. No window needs to stay open.
- Updates and renamed helpers inside protected folders are covered before they first run.
- The development version adds separate package rules for Store Codex, ChatGPT Classic and Claude. A package-only match is shown in amber, pending traffic validation. Other editions retain folder protection.
- The service rechecks registered locations when Windows reports an installer change. If a location disappears from discovery, its rules remain for at least one minute and until the folder is confirmed gone. A launch outside the protected folders can still precede registration or rule installation.
- Uses the virtual adapter Clash already has. No change to Clash settings or scripts, no extra adapter, no routing change.
- No driver, no second proxy core, no telemetry.

**Requirements**: 64-bit Windows 11 24H2 or later, and Clash Verge Rev or another client with a Mihomo core, with Tun Mode on.

This guide describes the development version. Its changes have yet to be built or tested. See the [validation record](docs/VALIDATION.md) for earlier releases.

**Use**. Download `AI-TUN-Guard.exe` from [Releases](https://github.com/liberum57/AI-TUN-Guard/releases/latest), open it, choose Install. Once the window shows Protection ready or Protected, close it. If it shows Protection unconfirmed, check the reason before using AI apps. If it shows Direct access blocked, open Clash Verge and turn on Tun Mode. To upgrade, open the newer file and choose Update. Do not uninstall first. If the new service fails to start, the installer attempts to restore the previous service and window. Check protection before using AI apps again.

**Daily use**. Search for AI-TUN-Guard in Start to check its status. Pause protection stops the service and removes its blocks, so AI apps may connect directly. Turn on protection starts it again. Protect when Windows starts independently controls the next boot. To keep the software installed but inactive, turn off automatic startup and pause protection. Killing the process does not remove the rules. A green Protected beside an application means that it runs from a protected folder. ChatGPT and Codex are one application today and share one row. Alert me to protection issues is off by default. When enabled, a helper checks every five seconds and alerts only while an AI app is running and the same problem was seen twice in a row. Blocked and unconfirmed alerts each appear at most once in ten minutes. A possible direct connection is always reported. Open Guard shows the protection page without starting an online check.

**Privacy**. Local check and the service work offline. AI risk check goes online only after Run check, and only through the Mihomo adapter. It contacts OpenAI or Anthropic, Cloudflare, Akamai, IPinfo and ipip.net. They see the exit IP of the route that Clash uses for them. For ipip.net, a site in China, that is usually the address of your own network. IPinfo is asked about the exit and DNS addresses. Results stay in memory. Windows language, regional settings and time zone are compared locally. Green means supported by evidence, amber a difference, red a refused region or an exit in mainland China, grey unknown. The answer covers this one request, not the route of the desktop apps, and is marked as out of date after 10 minutes or a network change. It proves neither account safety nor the absence of DNS or WebRTC leaks.

**Repair or remove without the window** in an administrator terminal

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" repair
```

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" uninstall
```

**Not covered**: direct connections made by Clash itself. In Direct mode, or when a rule sends a site to DIRECT, traffic still enters the virtual adapter and Clash then connects directly, so do not switch to Direct while using these applications. Also not covered: browsers, and shared programs such as Git, Python or Node installed elsewhere, even when an AI application starts them. Name lookups are sent by the Windows DNS service and may reach the system resolver while the proxy is down. Protected applications cannot bypass the adapter to reach local network devices. Loopback and local proxy ports are unaffected. Only Mihomo adapters are recognised: with the TUN of another core the applications stay offline.
