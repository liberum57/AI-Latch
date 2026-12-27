# AI Latch

Formerly AI-TUN-Guard. Open the new version and install it over the old name. Protection continues and your settings are kept.

**Codex, ChatGPT, Claude, Gemini and Antigravity can only connect through the Clash virtual adapter. When Clash stops, they go offline instead of connecting directly. Other software is unaffected.**

> **Before you start**: you need Clash Verge Rev or another client with a Mihomo core, with Tun Mode on. Without it, AI apps stay offline after installation. Other kinds of proxy clients are not supported yet.

[中文](README.md) · [Architecture (Chinese)](docs/ARCHITECTURE.md) · [Validation (Chinese)](docs/VALIDATION.md)

> Checked automatically on disposable Windows machines, including the current official applications without an account. Long signed-in use, sleep and network changes are still being validated in daily use.

- One native service starts with Windows by default. No window needs to stay open.
- Updates and renamed helpers inside protected folders are covered before they first run.
- Separate package rules exist for the Store editions of Codex, ChatGPT Classic and Claude. On their own they block both OpenAI applications in tests. The Store edition of Claude has not been tested separately. A package-only match is still shown as needing attention. Other editions rely on folder protection.
- The service rechecks registered locations when Windows reports an installer change. If a location disappears from discovery, its rules remain for at least one minute and until the folder is confirmed gone. A launch outside the protected folders can still precede registration or rule installation.
- Uses the virtual adapter Clash already has. No change to Clash settings or scripts, no extra adapter, no routing change.
- No driver, no second proxy core, no telemetry.

**Requirements**: 64-bit Windows 11 24H2 or later (Windows 10 22H2 and earlier Windows 11 can install it and get folder rules only. They are untested themselves. Windows Server 2022, which has no package rules either, passes the tests), and the Clash client described above. Nothing else to configure or install.

Version 1.3.0 blocks all protected apps when it detects Direct mode, a direct Global exit, or a matching AI connection routed directly in Rule mode. **Detection takes time and an initial request can escape.** See the [validation record](docs/VALIDATION.md).

**Use**. Download `AI-Latch.exe` from [Releases](https://github.com/liberum57/AI-Latch/releases/latest), open it, choose Install. If no Clash adapter is found, it asks before installing. Once the window shows Protected, close it. If it shows Needs attention, read the reason before using AI apps. If it shows AI apps are offline, open Clash Verge and turn on Tun Mode. To upgrade, choose Check now and then Update now in Settings, or open the newer file and choose Update. Do not uninstall first. If the new service fails to start, the installer attempts to restore the previous service and window. Check protection before using AI apps again.

**Daily use**. Search for AI Latch in Start to check its status. Pause protection stops the service and removes its blocks, so AI apps may connect directly. Turn on protection starts it again. Protect when Windows starts independently controls the next boot. To keep the software installed but inactive, turn off automatic startup and pause protection. Killing the process does not remove the rules. A green Protected beside an application means that it runs from a protected folder. ChatGPT and Codex are one application today and share one row. Tray icon and reminders is on by default and can be turned off in Settings. A helper checks every five seconds and shows an icon: a green dot for protected, a red one when it needs a look. Hover for the reason, click to open the window. The taskbar icon of an open window shows the same colours, and the default one while minimized. It stays quiet after installing or updating. Once per Windows sign-in, when you first open a ChatGPT, Codex or Claude window while protected, it offers a network check, which goes online only if you choose Run check. Command-line versions have no window and do not trigger it. It alerts only while an AI app is running. A detected block is reported on the first observation. Other problems have to be seen twice in a row, and alerts about being offline or unverified protection appear at most once in ten minutes each. An app outside the protected folders is always reported. See why shows the protection page without starting an online check.

**Privacy**. Local check and the service work offline. Network check goes online only after Run check, and only through the Mihomo adapter. It contacts OpenAI or Anthropic, Cloudflare, Akamai, IPinfo, proxycheck.io and ipip.net. They see the exit IP of the route that Clash uses for them. For ipip.net, a site in China, that is usually the address of your own network. IPinfo is asked about the exit and DNS addresses, proxycheck.io about the type of the AI exit and its VPN, proxy, Tor, crawler and abuse records. Those are shown as this one database gives them, without a score, and its free questions are counted per exit address. Results stay in memory. Windows language, regional settings and time zone are compared locally. DNS, UDP and the settings of this computer show the actual place or value: green when it matches the region of the AI exit, amber when it does not. Red means a refused region, an exit or DNS server in mainland China, or UDP that shares the exit of sites in China. Grey is unknown. Public DNS often answers from another region, so amber there is only a difference. The answer covers this one request, not the route of the desktop apps, and is marked as out of date after 10 minutes or a network change. It proves neither account safety nor the absence of DNS or WebRTC leaks.

**Repair or remove without the window** in an administrator terminal

```powershell
& "$env:ProgramFiles\AILatch\AILatch.exe" repair
```

```powershell
& "$env:ProgramFiles\AILatch\AILatch.exe" uninstall
```

**Getting back online**. After a whole-core block, choose a proxy node. The service restores access once it confirms the change. A rule incident stays blocked even when the connection disappears or the service restarts. Correct the rule, switch to Rule mode and choose Protection → Recheck rules. Confirm the administrator prompt. A fresh snapshot with no matching direct connection allows a retry. This cannot predict where a future request will go. Do not pause protection to reset the block.

**Local history**. Off by default. Settings → General → Local history enables a machine-wide event log. Open folder shows the events-*.log files. They contain UTC timestamps, status, rule counts and change markers, with no paths, IP addresses, hosts, account details or message content. No uploads. Anyone with read access to the installation folder can see these files. Seven UTC dates at most while the service runs, up to 64 KiB per date. Disabling stops new entries. These events cannot prove that no traffic escaped.

**Limits**. The service queries the local Mihomo pipe with a nominal 250 ms delay between successful checks. It reads active connections in Rule mode and matches the AI process, its service domain and a DIRECT exit. Short connections, missing metadata, unsupported services, unknown direct exit names and unavailable controllers may prevent detection. A previous block survives controller loss. Disabling tray reminders leaves enforcement intact. Unknown paths are checked about every two seconds. Short-lived programs may exit before detection. Before first launch, an administrator can run AILatch.exe prepare "D:\Tools\AI\codex.exe" with the actual path of a supported local program. Repeat after pausing and resuming. Also not covered: AI programs inside WSL, Docker or a virtual machine, including the one that Claude can use (Cowork), which is untested, browsers, and shared programs such as Git, Python or Node installed elsewhere, even when an AI application starts them. Name lookups are sent by the Windows DNS service and may reach the system resolver while the proxy is down. Protected applications cannot bypass the adapter to reach local network devices. Loopback stays available except for the HTTP, SOCKS and mixed ports reported by the core during a direct block. Other local forwarding programs are outside this protection. Only Mihomo adapters are recognised: with the TUN of another core the applications stay offline.
