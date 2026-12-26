# AI-TUN-Guard

Windows 断线保护独立项目。默认仅开发和离线验证，不部署、停用或重启用户的现有保护。安装脚本与受保护副本的路径约定、任务名和规则组变更需要迁移与回退测试。用户态诊断不能自动放宽规则。

- 在 Windows 用 Python 3 和 Windows PowerShell 5.1 运行 python -B -m unittest discover -s tests -v。模拟测试不得操作真实防火墙或服务。
- 提交前运行 python -B scripts/check_public.py --staged。公开仓库只使用 GitHub noreply 身份，不提交真实路径、凭据、订阅、个人数据或日志。
- 只读检查匹配路径不能代替出口测试。涉及网络状态变更须先明确测试范围和恢复方法。
- 只有 main 的测试失败会让整轮运行失败并触发 GitHub 邮件。其他分支和合并请求即使有作业失败，整轮仍显示成功，合并前须逐个核对作业结果（gh run view <id> --json jobs）。
