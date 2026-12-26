# 验真 · 只读 MCP

在 Python 3.12 环境安装 `mcp>=1.30,<2`，连接已启动的本机 Fusion 服务。源码模式需要保留仓库中的三个 Skill 目录。独立分发版内含这三个技能，解压后直接运行。与早期内置示例的 yanzhen-mcp 分开使用。

```sh
YZ_PORT=8767 YZ_MCP_JOBS="$JOB" python server.py
```

在 MCP 客户端使用 stdio 传输，命令指向上述环境的 Python，参数填 server.py 的绝对路径。由宿主设置端口和允许读取的任务 ID，多个 ID 用英文逗号隔开。未绑定时默认拒绝。不要在会话消息中传入凭据。

- `acceptance_status(job_id)` 读取执行状态、计数与缺口类别，`not_reviewed` 表示尚未独立复算。
- `review_acceptance(job_id, expected_sha256)` 下载临时副本，检查任务和归档绑定，分别运行清单检查和证据复算。临时副本在调用结束后清理。预期摘要优先从独立台账取得。

两项工具只访问本机服务，不接收模型提供的 URL、路径、脚本或批准指令。核验复用三个技能中的标准库脚本，不发送模型请求。读取失败返回 `unresolved`。只有 `verification=consistent` 表示记录可复算，交付结论以 `project_decision` 为准。
