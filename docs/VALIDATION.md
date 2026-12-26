# 验证记录

三种状态分开记录。**隔离验证**指 GitHub 托管的一次性 Windows Server 2025 测试机，使用真实服务、真实 Mihomo v1.19.36、合成客户端和本机模拟节点。**本机只读**指只读取信息、不改动任何设置。没有列为通过的项目一律视为未完成。

判断是否泄漏不看客户端报错，而看两处：共享路径的模拟上游是否收到请求，物理网卡上是否出现发往目标的数据包。每轮先让客户端直连一次，确认抓包能看到它。

## 隔离验证通过

| 场景 | 结果 | 测试 |
| --- | --- | --- |
| 目录范围 | 规则生效后才出现的新版本目录和新文件名仍受限，相似名称的目录和普通程序不受影响 | [Steer](../lab/Steer.py) |
| 应用无代理设置 | TCP、UDP（含不调用 connect 的发送）在 IPv4 和 IPv6 上都进入专用入口 | [Steer](../lab/Steer.py)、[Product](../lab/Product.py) |
| 误切 Direct | 受保护应用仍走绑定的节点 | [Steer](../lab/Steer.py)、[Product](../lab/Product.py) |
| 完整 TUN 接管 | 全局路由、strict-route、假 IP、DNS 劫持同时开启时，域名原样交给节点，普通软件照常直连 | [Network](../lab/Network.py) |
| 代理未启动、崩溃、重启、配置重载、节点断开 | 未观察到外发，恢复后自动可用 | [Network](../lab/Network.py) |
| 物理网卡重启、专用网卡被禁用、选路选项被关闭 | 未观察到外发 | [Network](../lab/Network.py) |
| 专用网卡转发属性被改回 | 未观察到外发，自动修正 | [Product](../lab/Product.py) |
| 指定物理网卡地址发起连接 | 被拒绝 | [Steer](../lab/Steer.py)、[Product](../lab/Product.py) |
| 普通程序指定专用入口地址 | 被拒绝 | [Product](../lab/Product.py) |
| 服务被结束、停止，规则被删除 | 停止期间仍阻断，崩溃后约 1 秒恢复，规则自动补回 | [Product](../lab/Product.py) |
| 长连接 | 服务崩溃、升级和客户端更新期间不中断 | [Network](../lab/Network.py) |
| 安装、升级、回滚、修复、卸载 | 无法启动的新版自动退回，卸载后无残留规则、服务、文件和注册信息 | [Product](../lab/Product.py)、[Setup](../lab/Setup.py) |
| 旧版迁移 | 两版可同时工作，停用旧版前核对覆盖，可恢复 | [Setup](../lab/Setup.py) |

## 本机只读

- 旧版管理的 197 条程序路径与 12 个目录范围比对，无遗漏。这是用同样规则做的文本比对，不是真实过滤结果。
- 管理窗口在 Windows 11 上显示正常，能识别旧版。未在日用电脑上执行安装。

## 尚未验证

- 真实 Codex、ChatGPT、Claude、Gemini、Antigravity 的登录、对话、更新和长时间使用。
- 真实节点、Wi-Fi 切换、VPN 共存、休眠和唤醒。服务会响应唤醒事件，但托管测试机不能休眠。
- 重启后的开机顺序。服务设为自动启动，规则持久保存，托管测试机不能中途重启。
- Windows 11 正式版本。测试机是同一内核版本（26100）的 Windows Server 2025。
- 代码签名。未签名的安装包可能触发 SmartScreen 提示。
- Clash Verge Rev 界面内的完整加载流程，以及其他 Mihomo 客户端。

## 重现

推送到 `main` 或 `feat/**` 会运行除长测外的全部项目。提交说明含 `[soak]` 时运行 35 分钟空闲测量，含 `[speed]` 时比较入口设置。
