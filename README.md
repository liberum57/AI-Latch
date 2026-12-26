# AI-TUN-Guard

**让 Codex、ChatGPT、Claude、Gemini、Antigravity 只能经 Clash 的虚拟网卡联网。Clash 退出或崩溃时它们停网，不会改走直连，其他软件不受影响。**

[English](README.en.md) · [架构](docs/ARCHITECTURE.md) · [验证记录](docs/VALIDATION.md) · [旧版 PowerShell Guard](docs/LEGACY.md)

> 已通过一次性 Windows 测试机的自动化验收，并用未登录的官方客户端验证断线不直连。登录后的长时间使用、睡眠唤醒和换网仍在日常使用中验证，见[验证记录](docs/VALIDATION.md)。

## 特点

- 安装后默认随 Windows 启动，无需每天打开。只常驻一个原生服务，空闲时几乎不占 CPU。
- 按应用的安装目录保护。客户端升级、换文件名、新增辅助程序都不需要重新扫描。
- 直接使用 Clash 已有的虚拟网卡。不改 Clash 设置和脚本，不加网卡，不改系统路由。
- 不装驱动，不运行第二个代理内核，不联网更新。后台服务和本机自检都不访问外网。

## 需要什么

- Windows 11 24H2 或更新版本，64 位。
- Clash Verge Rev 或其他使用 Mihomo 内核的客户端，并开启 Tun Mode（虚拟网卡模式）。

## 快速开始

1. 从 [Releases（发布）](https://github.com/liberum57/AI-TUN-Guard/releases/latest) 下载并打开 `AI-TUN-Guard.exe`，选择 Install（安装），在 User Account Control（用户账户控制）中选择 Yes（是）。程序没有代码签名，会显示 Unknown publisher（未知发布者）。
2. 显示 Protected（保护中）即完成，可以关闭窗口。显示 Blocked until Clash returns（已阻断，等待 Clash）时，打开 Clash Verge 并启用 Tun Mode（虚拟网卡模式）。
3. 日后从 Start（开始菜单）搜索 AI-TUN-Guard，即可查看状态或更改设置。关闭窗口不改变保护状态。

| 状态 | 含义 |
| --- | --- |
| Protected 保护中 | 规则已生效，Clash 的虚拟网卡在运行 |
| Blocked until Clash returns 已阻断，等待 Clash | 没找到唯一可用的 Mihomo 虚拟网卡，受保护应用无法对外直连 |
| Protection paused 已暂停保护 | Guard 的服务已退出，阻断已解除，AI 应用可能直连 |
| Protection is off 保护未启动 | 手动启动模式下服务未运行，选择 Resume protection（恢复保护） |
| Service stopped 后台服务已停止 / Needs attention 需要处理 | 暂时无法确认保护，原有规则可能仍在。选择 Repair（修复） |

### 暂停与开机自启

两个控制项彼此独立，更改时需要管理员权限。

- Pause protection（暂停保护）会结束服务并移除本软件的阻断规则。Resume protection（恢复保护）立即重新启用。两项均保留原来的开机自启选择。结束进程不会解除阻断。
- Start with Windows（开机自启）只决定下次开机时是否启动。关闭时，本次保护仍继续，直到手动暂停、Windows 筛选引擎停止或系统重启。
- 希望保留安装但完全停用时，先关闭开机自启，再选择暂停保护。以后从开始菜单打开窗口即可恢复。恢复后如果希望下次开机也自动保护，请重新打开开机自启。

### 检查与隐私

- Local check（本机自检）只读查看系统、服务、虚拟网卡和服务报告的规则数量。应用列表表示安装目录的覆盖情况，不能证明某个应用已经安装或正在使用哪个出口。
- AI risk check（AI 风险检测）默认不联网。在保护中选择 Run check（开始检测）并确认后，窗口通过 Mihomo 虚拟网卡向 ipwho.is 查询出口地区、时区和网络归属，尝试读取 chatgpt.com 与 claude.ai 网站的诊断结果。对方能看到本次请求的出口 IP。窗口默认遮盖 IP，不保存历史，不上传 Windows 设置、账号或对话。
- 绿色代表与查询结果一致，红色代表存在差异。无法比较时显示未验证或未比较。网站、桌面客户端和检测请求可能按不同规则分流。地区建议仅供对照，不能判断账号安全、IP 信誉、DNS 或 WebRTC 是否泄漏。不会自动修改设置。

### 更新与维护

**升级**：打开新版文件，选择 Update（更新），不要先卸载。新版不能正常工作时自动退回原版，期间阻断不中断。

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
