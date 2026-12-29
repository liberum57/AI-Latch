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

**Clients**. Noticing direct routes inside Clash needs a local pipe of the core with `mihomo` in its name. According to their source code Clash Verge Rev and Clash Party provide one. Only Clash Verge Rev has been used on a real computer. With other clients the window shows Basic protection: AI apps still go offline when Clash stops, but direct routes inside Clash go unnoticed. Stay in Rule mode.

**Windows warnings**. The program is not code-signed. If Windows protected your PC appears, make sure the file comes from the release page, then choose More info → Run anyway. If Smart App Control blocks it, it cannot be installed: [Microsoft offers no exception for a single app](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions). Turning that feature off only for AI Latch is not recommended.

Version 1.7.1 blocks all protected apps when it detects Direct mode, a direct Global exit, or a matching AI connection routed directly in Rule mode. Programs are matched by name or protected folder, exits by type, including direct exits with a custom name and `COMPATIBLE`. **Detection takes time and an initial request can escape.** See the [validation record](docs/VALIDATION.md).

**Use**. Download `AI-Latch.exe` from [Releases](https://github.com/liberum57/AI-Latch/releases/latest), open it, choose Install. If no Clash adapter is found, it asks before installing. Once the window shows Protected, close it. If it shows Needs attention, read the reason before using AI apps. If it shows AI apps are offline, open Clash Verge and turn on Tun Mode. To upgrade, choose Check now and then Update now in Settings, or open the newer file and choose Update. Do not uninstall first. If the new service fails to start, the installer attempts to restore the previous service and window. Check protection before using AI apps again.

**Daily use**. Search for AI Latch in Start to check its status. Pause protection stops the service and removes its blocks, so AI apps may connect directly. Turn on protection starts it again. Protect when Windows starts independently controls the next boot. To keep the software installed but inactive, turn off automatic startup and pause protection. Killing the process does not remove the rules. A green Protected beside an application means that it runs from a protected folder. ChatGPT and Codex are one application today and share one row. Tray icon and reminders is on by default. Turn it off in Settings without affecting the service's network blocks. A green dot means protected. Ordinary outages use a neutral icon. Red means check the status. Hover for the reason or click to open the window.

**Opening an app while offline**. When TUN is unavailable, the tray tries to close newly launched desktop apps by default and explains what happened. Existing instances stay open. The service enforces network blocks independently. AI Latch never queues a launch or reopens an app.

- An existing app gets one notice as soon as the tray sees it in the foreground during an outage. If Clash drops again within a minute of recovery, the next notice waits until the outage has lasted about 10 seconds. Background apps already running, normal launches, idle TUN changes and recovery stay quiet.
- The tray checks the outage and process identity again before closing. A window may flash briefly. Apps started within about 90 seconds of signing in to Windows stay open, without network access. Later background launches can also be closed. Command-line tools stay open. Reopen closed apps yourself after recovery.
- See why opens Protection and refreshes local status. Choose Local check for more detail. Neither action starts an internet check.
- To keep new windows open, right-click the tray icon and clear Close new AI apps while offline. Upgrades respect an explicit choice. Turning this option or the tray off leaves network restrictions in force.
- A failed proxy node can leave TUN up. AI Latch does not probe node health or close apps solely on a timeout. When a rule misses a request, the remaining rules determine the route.
- Red warnings cover direct routes, disabled or unconfirmed protection, and apps outside protected folders. They wait until someone uses the computer, then stay for about 25 seconds. Persistent service failures trigger a warning even without a running AI app. After a direct block, switching back to Rule mode requires a fresh readable connection list with no matching direct route. A direct route discovered in Rule mode also requires a manual recheck.

**Privacy**. Local check and the service work offline. Network check goes online only after Run check, and only through the Mihomo adapter. It contacts OpenAI or Anthropic, Cloudflare, Akamai, IPinfo, proxycheck.io and ipip.net. They see the exit IP of the route that Clash uses for them. For ipip.net, a site in China, that is usually the address of your own network. IPinfo is asked about the exit and DNS addresses, proxycheck.io about the type of the AI exit and its VPN, proxy, Tor, crawler and abuse records. Those are shown as this one database gives them, without a score, and its free questions are counted per exit address. Results stay in memory. Windows language, regional settings and time zone are compared locally. DNS, UDP and the settings of this computer show the actual place or value: green when it matches the region of the AI exit, amber when it does not. Red means a refused region, an exit or DNS server in mainland China, or UDP that shares the exit of sites in China. Grey is unknown. Public DNS often answers from another region, so amber there is only a difference. The answer covers this one request, not the route of the desktop apps, and is marked as out of date after 10 minutes or a network change. It proves neither account safety nor the absence of DNS or WebRTC leaks.

**Repair or remove without the window** in an administrator terminal

```powershell
& "$env:ProgramFiles\AILatch\AILatch.exe" repair
```

```powershell
& "$env:ProgramFiles\AILatch\AILatch.exe" uninstall
```

**Getting back online**. After a whole-core block, choose a proxy node. The service restores access once it confirms the change. A rule incident stays blocked even when the connection disappears or the service restarts. Correct the rule, switch to Rule mode and choose Protection → Recheck rules. Confirm the administrator prompt. A fresh snapshot with no matching direct connection allows a retry. This cannot predict where a future request will go. Do not pause protection to reset the block.

**Local history**. Off by default. Settings → General → Local history enables a machine-wide event log. Open folder shows the events-*.log files. They contain UTC timestamps, status, rule counts and change markers, how many connections the rules refused, how many the core sent out without a node, timings and error codes, with no paths, IP addresses, hosts, account details or message content. No uploads. Anyone with read access to the installation folder can see these files. Seven UTC dates at most while the service runs, up to 1 MiB per date. Disabling stops new entries. These events cannot prove that no traffic escaped.

**Limits**. The service follows the log of the local Mihomo core for new connections and asks for its mode with a nominal 100 ms delay in Rule mode and 250 ms in other modes. In Rule mode it also reads the active connections every two seconds, and matches the AI process, its service domain and a direct exit. Short connections, missing metadata, unsupported services, custom direct exits from a proxy provider and unavailable controllers may prevent detection. A previous block survives controller loss. Disabling tray reminders leaves enforcement intact. Unknown paths are checked about every two seconds. Short-lived programs may exit before detection. Before first launch, an administrator can run AILatch.exe prepare "D:\Tools\AI\codex.exe" with the actual path of a supported local program. Repeat after pausing and resuming. Also not covered: AI programs inside WSL, Docker or a virtual machine, including the one that Claude can use (Cowork), which is untested, browsers, and shared programs such as Git, Python or Node installed elsewhere, even when an AI application starts them. Name lookups are sent by the Windows DNS service and may reach the system resolver while the proxy is down. Protected applications cannot bypass the adapter to reach local network devices. Loopback stays available except for the HTTP, SOCKS and mixed ports reported by the core while TUN is unavailable or a direct block is in effect. Other local forwarding programs are outside this protection. Only Mihomo adapters are recognised: with the TUN of another core the applications stay offline.
