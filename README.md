# AI-TUN-Guard

**让 Codex、ChatGPT、Claude、Gemini、Antigravity 只能经代理联网。代理断开时它们停网，不会改走直连，其他软件不受影响。**

[English](README.en.md) · [架构](docs/ARCHITECTURE.md) · [验证记录](docs/VALIDATION.md) · [旧版 PowerShell Guard](docs/LEGACY.md)

> 0.2.0 为测试版，已通过一次性 Windows 测试机的自动化验收，尚未在真实客户端、真实节点和日用电脑上验收。日用请继续使用[旧版](docs/LEGACY.md)。

## 特点

- 装一次后随 Windows 启动，不需要打开窗口。常驻一个原生服务，工作集约 3.5 MiB，空闲时几乎不占 CPU。
- 按应用的安装目录保护。客户端升级、换文件名、新增辅助程序都不需要重新扫描。
- 应用不需要支持代理设置。Windows 按程序把连接送进专用虚拟网卡。
- 误切 Direct（直连）模式不影响受保护应用的出口。
- 不装驱动，不运行第二个代理内核，不改系统路由表，不联网更新，不收集数据。

## 需要什么

- Windows 11 24H2 或更新版本，64 位。
- Clash Verge Rev 或其他使用 Mihomo 内核的客户端，内核以管理员权限或服务模式运行。

## 快速开始

1. 打开 `AI-TUN-Guard.exe`，选择 Install（安装），在 User Account Control（用户账户控制）中选择 Yes（是）。
2. 窗口显示“已阻断，等待代理入口”时，选择 Set up the entry（设置代理入口），按提示把脚本粘贴到 Clash Verge 的 Global Extend Script（全局扩展脚本）。
3. 显示 Protected（保护中）即完成，可以关闭窗口。

| 状态 | 含义 |
| --- | --- |
| Protected 保护中 | 规则和专用入口都已生效 |
| Blocked, waiting for the proxy entry 已阻断，等待代理入口 | AI 应用离线。代理未运行，或尚未加入入口 |
| Background service is not running 后台服务未运行 | 阻断规则仍在，AI 应用离线，选择 Repair（修复） |
| Needs attention 需要处理 | 服务正在重试，AI 应用离线 |

**升级**：打开新版文件，再次选择安装。新版不能正常工作时自动退回原版，期间阻断不中断。

**离线修复与卸载**：窗口里的 Repair（修复）和 Uninstall（卸载）都不需要网络。窗口无法打开时，在管理员终端运行：

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" repair
```

```powershell
& "$env:ProgramFiles\AITunGuard\AITunGuard.exe" uninstall
```

**从旧版迁移**：新版与旧版可以同时运行。新版显示保护中之后，窗口会出现 Retire the previous edition（停用旧版）。停用前会确认旧版管理的每个程序都已被新版覆盖，并保留备份，之后可随时恢复。

## 不能保护什么

- 浏览器，以及由 AI 应用启动、但安装在别处的 Git、Python、Node 等共享程序。
- 域名查询。它由 Windows 的 DNS 服务代发，代理断开时域名可能交给系统 DNS，网页和对话内容不会。
- 受保护应用访问局域网设备时同样经过代理，通常无法连上。本机回环不受影响。
- 节点本身的可靠性、账号风控，以及拥有管理员权限的恶意程序。

## 开发

```powershell
python -B -m unittest discover -s tests -v
```

```powershell
node tests/test_entry.js
```

`src/service` 需要 Visual Studio C++ 生成工具，`src/app` 使用 Windows 自带的编译器。`lab` 会安装服务并破坏网络，只能在 GitHub 托管的一次性测试机上运行。
