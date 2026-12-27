# 验真 · 只读 MCP

在 Python 3.12 环境安装 `mcp>=1.30,<2`，连接已启动的本机 Fusion 服务。源码模式需要保留仓库中的三个 Skill 目录。独立分发版内含这三个技能，解压后直接运行。与早期内置示例的 yanzhen-mcp 分开使用。

```sh
YZ_PORT=8767 YZ_MCP_JOBS="$JOB" python server.py
```

在 MCP 客户端使用 stdio 传输，命令指向上述环境的 Python，参数填 server.py 的绝对路径。由宿主设置端口和允许读取的任务 ID，多个 ID 用英文逗号隔开。未绑定时默认拒绝。不要在会话消息中传入凭据。

- `acceptance_status(job_id)` 读取执行状态、计数与缺口类别，`not_reviewed` 表示尚未独立复算。
- `review_acceptance(job_id, expected_sha256)` 下载临时副本，检查任务和归档绑定，分别运行清单检查和证据复算。临时副本在调用结束后清理。预期摘要优先从独立台账取得。

两项工具只访问本机服务，不接收模型提供的 URL、路径、脚本或批准指令。核验复用三个技能中的标准库脚本，不发送模型请求。读取失败返回 `unresolved`。只有 `verification=consistent` 表示记录可复算，交付结论以 `project_decision` 为准。

### 局部证据

带冻结方案的任务通过离线核对后，`review_acceptance` 还返回 `scoped_observations`，按类别和状态计数。一次业务操作可以产生多类证据，数量不可相加为用例数。缺少某个类别表示没有相应记录。原始响应、仓库名、路径和身份名称均不在摘要中。

| 类别 | 解释 |
| --- | --- |
| `transfer`、`member_read`、`continuation` | 分别记录跨角色操作、独立成员读取要求和后续步骤。仅核对实际执行的范围。 |
| `server_table`、`record_fields` | 服务器两次返回同一标记、同一行字段是否与提交样本一致。页面可见性另行核实。 |
| `prior_record` | 第二组样本写入前后复读第一组。`retained` 表示编号和提交字段未变，`difference` 表示存在差异，`incomplete` 表示复核不完整。 |
| `collection_flow` | 接口创建前后回读。 |
| `linked_views` | 列表与详情间的样本和反例核对。 |
| `role_collection` | 跨角色写入、独立回读和对照。`needs_review` 表示需复核对照组的可见内容。 |
| `role_recheck` | 读取、对照、再读取的重复观测。`control_missing` 是 404，`control_forbidden` 是 403。仅凭观测无法证明差异由哪条规则导致。 |
| `detail_pair` | 同一身份下两条不同记录的列表和详情是否一致。样本不足单列，不推断所有分页。 |
| `broadcast` | 只核实指定的测试信号和播放器，不外推客户端兼容性。 |

这些计数不能覆盖项目级结论。`verification=consistent` 与 `project_decision=inconclusive` 可以同时成立。
