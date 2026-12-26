# AI-TUN-Guard

**让 Codex、ChatGPT、Claude、Gemini、Antigravity 只能经 Clash 的虚拟网卡联网。Clash 退出或崩溃时它们停网，不会改走直连，其他软件不受影响。**

[English](README.en.md) · [架构](docs/ARCHITECTURE.md) · [验证记录](docs/VALIDATION.md) · [旧版 PowerShell Guard](docs/LEGACY.md)

> 已通过一次性 Windows 测试机的自动化验收，并用未登录的官方客户端验证断线不直连。登录后的长时间使用、睡眠唤醒和换网仍在日常使用中验证，见[验证记录](docs/VALIDATION.md)。

## 特点

- 装一次后随 Windows 启动，不需要打开窗口。常驻一个原生服务，工作集约 2.3 MiB，空闲时几乎不占 CPU。
- 按应用的安装目录保护。客户端升级、换文件名、新增辅助程序都不需要重新扫描。
- 直接使用 Clash 已有的虚拟网卡。不改 Clash 设置和脚本，不加网卡，不改系统路由。
- 不装驱动，不运行第二个代理内核，不联网更新，不收集数据。

## 需要什么

- Windows 11 24H2 或更新版本，64 位。
- Clash Verge Rev 或其他使用 Mihomo 内核的客户端，并开启 Tun Mode（虚拟网卡模式）。

## 快速开始

1. 从 [Releases（发布）](https://github.com/liberum57/AI-TUN-Guard/releases/latest) 下载并打开 `AI-TUN-Guard.exe`，选择 Install（安装），在 User Account Control（用户账户控制）中选择 Yes（是）。程序没有代码签名，会显示 Unknown publisher（未知发布者）。
2. 显示 Protected（保护中）即完成，可以关闭窗口。显示“已阻断，等待 Clash”时，打开 Clash Verge 并启用 Tun Mode（虚拟网卡模式）。

| 状态 | 含义 |
| --- | --- |
| Protected 保护中 | 规则已生效，Clash 的虚拟网卡在运行 |
| Blocked, waiting for Clash 已阻断，等待 Clash | AI 应用离线。Clash 未运行，或没有开启虚拟网卡模式 |
| Background service is not running 后台服务未运行 | 阻断规则仍在，AI 应用离线，选择 Repair（修复） |
| Needs attention 需要处理 | 服务正在重试，AI 应用离线 |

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
