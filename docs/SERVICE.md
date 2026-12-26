# Windows 服务开发版

目前只有针对一次性 Windows 机器的测试绑定。正式版本未开放安装。源码更新、构建预览和运行预览都不会注册服务。不得把实验脚本复制到日用机器上运行。

## 已实现的行为

- C++ 服务通过 Windows 服务控制管理器启动，依赖基础筛选引擎 BFE。测试服务为手动启动，未在真实用户设备设置自启动。
- 在报告运行前提交持久阻断。测试客户端只允许向一个固定 IPv4 回环 TCP 入口发起连接。其余目标、端口、协议和 IPv6 受限制。回环 TCP 专用端口另有双栈监听限制，其他应用不能再占用它。这不适用于普通共享端口。
- 每秒检查入口归属和过滤对象。只有两个连续样本的监听 PID 相同、进程仍在运行、路径匹配时才尝试解除临时全阻断。检查失败时保持或重新进入阻断。路径匹配不能验证签名、配置或实际出口。
- 缺失的规则在一次事务中补回。修复前存在时间差。标识碰撞或对象内容不符会拒绝覆盖并返回错误，不能声称策略在遭到外部修改时始终完整。正常停止时恢复临时阻断并保留持久规则。
- 实验安装脚本将服务和测试程序放在隔离机的独立 Program Files 子目录。使用系统账户运行，故障恢复延迟设为 4、8、15 秒。只终止已核对路径的测试进程，控制程序验证退出期间的阻断，卸载仅回收实验服务及匹配的 WFP 对象，测试文件随整台测试机销毁。

## 测试边界

[首次服务回归](https://github.com/liberum57/AI-TUN-Guard/actions/runs/51961136510) 和[端口接管实验](https://github.com/liberum57/AI-TUN-Guard/actions/runs/51961405857) 采用合成客户端。后续服务集成实验使用固定摘要的 Mihomo 和本地模拟上游，核验双向数据及后端退出后的阻断。所有网络目标均为回环。未接管用户系统路由、真实订阅、真实客户端或在机器上发出 AI 请求。

该绑定测试精确路径的显式 TCP 入口。前置 TUN 进程分流、普通套接字和 UDP 转发仍是独立实验。正式版还需要把用户会话发现的应用与受保护的服务策略安全地关联，验证文件来源与更新、最小权限、崩溃期间监听进程更换、服务冷启动、BFE 故障、离线回退和长时间运行。服务不会启动用户代理，自动恢复仅指恢复自身和过滤条件。

[服务入口](https://learn.microsoft.com/en-us/windows/win32/services/service-servicemain-function) · [TCP 监听列表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) · [WFP 过滤层条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)
