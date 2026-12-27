# AI-TUN-Guard

**让 Codex、ChatGPT、Claude、Gemini、Antigravity 只能经 Clash 的虚拟网卡联网。Clash 退出或崩溃时它们停网，不会改走直连，其他软件不受影响。**

[English](README.en.md) · [架构](docs/ARCHITECTURE.md) · [验证记录](docs/VALIDATION.md) · [旧版 PowerShell Guard](docs/LEGACY.md)

> 已发布的 1.1.0 在一次性 Windows 测试机上做过隔离测试和未登录的官方客户端验证。下文描述开发中的下一版，尚未编译和测试。详见[验证记录](docs/VALIDATION.md)。

## 特点

- 安装后默认随 Windows 启动，无需每天打开。只常驻一个原生服务，空闲时几乎不占 CPU。
- 已覆盖目录内的新版本、改名程序和新增辅助程序继续受保护，无需等待扫描。
- 开发版为商店版 Codex、ChatGPT 经典版和 Claude 增加独立的应用包身份规则。仅匹配身份时显示黄色，实际拦截仍待验证。其他版本继续按目录保护。
- 直接使用 Clash 已有的虚拟网卡。不改 Clash 设置和脚本，不加网卡，不改系统路由。
- 不装驱动，不运行第二个代理内核，不联网更新。后台服务和本机自检都不访问外网。

## 需要什么

- Windows 11 24H2 或更新版本，64 位。
- Clash Verge Rev 或其他使用 Mihomo 内核的客户端，并开启 Tun Mode（虚拟网卡模式）。

## 快速开始

1. 从 [Releases（发布）](https://github.com/liberum57/AI-TUN-Guard/releases/latest) 下载并打开 `AI-TUN-Guard.exe`，选择 Install（安装），在 User Account Control（用户账户控制）中选择 Yes（是）。程序没有代码签名，会显示 Unknown publisher（未知发布者）。
2. 显示 Protection ready（保护已就绪）或 Protected（保护中）即完成，可以关闭窗口。显示 Direct access blocked（直连已阻断）时，打开 Clash Verge 并启用 Tun Mode（虚拟网卡模式）。
3. 日后从 Start（开始菜单）搜索 AI-TUN-Guard，即可查看状态或更改设置。关闭窗口不改变保护状态。

| 状态 | 含义 |
| --- | --- |
| Protection ready 保护已就绪 | 规则与虚拟网卡已就绪，未发现运行中的 AI 应用 |
| Protected 保护中 | 已核对运行中的 AI 应用，程序文件位于保护范围内 |
| Protection unconfirmed 保护待确认 | 暂时无法完整核实目录、应用或网卡。先看首页提示，确认后再使用 AI 应用 |
| Direct access blocked 直连已阻断 | 没找到唯一可用的 Mihomo 虚拟网卡，受保护应用无法对外直连 |
| An app is not covered 有应用未覆盖 | 正在运行的 AI 应用不在受保护的目录里，可能直连。先退出它 |
| Protection is off 保护未开启 | 已暂停，或手动启动模式下服务未运行。AI 应用可能直连，选择 Turn on protection（开启保护） |
| Needs attention 需要处理 | 服务停止、报告过期或内容不符，无法确认保护，原有规则可能仍在。选择 Repair（修复） |

ChatGPT 和 Codex 现在是同一个应用，合并显示。应用列表中的绿色 Protected（已保护）表示该应用正在运行，而且程序文件确实位于受保护的目录。未运行时只显示 Rules ready（规则已就绪），查不到程序位置时显示 Unconfirmed（无法确认）。

### 暂停与开机自启

两个控制项彼此独立，更改时需要管理员权限。

- Pause protection（暂停保护）会结束服务并移除本软件的阻断规则。Turn on protection（开启保护）立即重新启用。两项均保留原来的开机自启选择。结束进程不会解除阻断。
- Protect when Windows starts（开机自动保护）只决定下次开机时是否启动。关闭时，本次保护仍继续，直到手动暂停、Windows 筛选引擎停止或系统重启。
- 希望保留安装但完全停用时，先关闭开机自启，再选择暂停保护。以后从开始菜单打开窗口即可恢复。恢复后如果希望下次开机也自动保护，请重新打开开机自启。
- Alert me to protection issues（仅在保护异常时提醒）默认关闭。打开后，提醒程序会随登录启动，每 5 秒检查一次。只在 AI 应用运行、且连续两次发现同一保护问题时提醒。直连已阻断和保护待确认这两类提醒，各自 10 分钟内最多一次。可能直连时每次都会提醒。选择 Open Guard（打开 Guard）可查看保护页，不会触发联网检测。关闭提醒不影响保护。

### 检查与隐私

- Local check（本机自检）只读查看系统、服务、虚拟网卡和服务报告的规则数量，不能证明某个应用正在使用哪个出口。
- AI risk check（AI 风险检测）只在点击 Run check（开始检测）后联网，全部请求限定在 Mihomo 虚拟网卡上，失败时不改走其他网卡。窗口默认遮盖 IP，不保存结果，不上传 Windows 设置、账号或对话。每次会访问：

  | 对方 | 用途 | 对方能看到 |
  | --- | --- | --- |
  | OpenAI 或 Anthropic 的网站、接口和状态页 | 它们看到的出口、是否拒绝该地区、服务是否正常 | AI 出口 IP |
  | Cloudflare | 其他海外网站的出口、UDP 出口 | 对应线路的出口 IP |
  | ipip.net | 国内网站的出口，用来提示是否误用直连 | 国内线路的出口 IP，规则模式下通常是本地网络的 IP |
  | Akamai | 一次域名查询由哪台服务器完成 | DNS 服务器的 IP |
  | IPinfo | 查询 AI 出口、DNS 服务器和不同的 UDP 出口的归属 | 被查询的 IP，以及这条线路的出口 IP |

- 绿色代表有依据的一致，橙色代表存在差异，红色代表官方接口拒绝该地区或出口在中国大陆，灰色代表未知。没有评分。
- 结果只说明 Guard 这一次请求。桌面应用可能走另一条线路。DNS 或 UDP 地区一致不能证明没有泄漏，接口没有拒绝也不代表账号可用。Clash 切换节点时本机没有变化可查，因此结果 10 分钟后或网络变化后标为可能过期，需要手动重新检测。

### 更新与维护

**AI 客户端自动更新**时，无需打开 Guard。安装程序向 Windows 登记新位置后，服务会在收到通知时复核。旧位置从扫描结果中消失后，至少保留原保护一分钟，之后还要确认目录确实消失才会清理。新程序若在规则生效前从全新位置启动，或从未登记的临时目录运行，仍可能直连。

**升级**：打开新版文件，选择 Update（更新），不要先卸载。新服务启动失败时，安装程序会尝试恢复原服务和窗口。如果提示恢复失败，先退出 AI 应用，确认保护状态后再使用。

**离线修复与卸载**：窗口里的 Repair（修复）和 Uninstall（卸载）都不需要网络。窗口无法打开时，在管理员终端运行：

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" repair
```

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" uninstall
```

**从旧版迁移**：新版与旧版可以同时运行。新版显示保护中之后，窗口会出现 Retire the previous edition（停用旧版）。停用前会确认旧版管理的每个程序都已被新版覆盖，然后删除旧版的规则、任务和程序。

## 不能保护什么

- **Clash 自己发出的直连。** 切到 Direct（直连）模式，或分流规则把某个网站设为直连时，流量仍经过虚拟网卡，再由 Clash 直接发出。使用 AI 应用时不要切到 Direct。
- 浏览器，以及由 AI 应用启动、但安装在别处的 Git、Python、Node 等共享程序。
- 域名查询。它由 Windows 的 DNS 服务代发，代理断开时域名可能交给系统 DNS，网页和对话内容不会。
- 受保护应用不能绕过虚拟网卡访问局域网设备，是否能连上取决于 Clash 的设置。本机回环和本机代理端口不受影响。
- 只识别 Mihomo 内核的虚拟网卡。改用 v2rayN 等其他内核的 TUN 时，受保护应用保持离线。
- 节点本身的可靠性、账号风控，以及拥有管理员权限的恶意程序。

## 开发

```powershell
python -B -m unittest discover -s tests -v
```

`src/service` 需要 Visual Studio C++ 生成工具，`src/app` 使用 Windows 自带的编译器。`lab` 会安装服务并破坏网络，只能在 GitHub 托管的一次性测试机上运行。
