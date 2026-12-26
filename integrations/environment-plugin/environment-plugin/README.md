# 验真 · 环境预演

`yz_environment` 是 openJiuwen 原生工具。它在验真的工程快照上检查依赖清单，按授权试启动隔离服务，记录 HTTP 状态和容器存活情况，再回收本次资源。适合在安排浏览器和接口测试前确认启动条件，或排查一次环境还原失败。

## 包与依赖

* 外层 `environment-plugin/plugin.yaml` 和内层同名目录构成 [SkillHub 的 agent-plugin 包](https://github.com/openJiuwen-ai/skillhub/blob/26f25fcab73f523fe1fa8daba10fb1b3b9753e69/marketplace/plugins_market/validation/types/agent_asset.py)。原生加载器读取内层 `manifest.json`。与 [JiuwenSwarm 的原生扩展机制](https://github.com/openJiuwen-ai/jiuwenswarm/blob/1a2326b318b9870d48563ef305eaba28d41b2965/docs/en/NativePluginRuntime.md) 配合时，插件没有额外的模型、角色或宿主服务声明。
* Python 3.12、`openjiuwen==0.1.19.post2` 已实测。仅检查清单时，可在独立环境安装该 SDK。预演还需要宿主能导入本版验真的 Python 包，能访问其预备镜像、脚本和 Docker 引擎。建议从验真仓库根目录执行 `python -m pip install -e '.[openjiuwen]'`，按仓库文档准备运行器。部分依赖还原可能需要外网和磁盘缓存。
* 从验真仓库根目录打包。压缩包中最外层保留 `environment-plugin/`，不要扁平化两层目录。

```sh
(cd integrations && zip -X -r /tmp/environment-plugin.zip environment-plugin \
  -x '*/__pycache__/*' '*.pyc' '*/.DS_Store')
```

## 绑定与调用

宿主启动前指定一个可信的验真快照存储目录和一个已导入项目的 32 位小写十六进制 ID。工程 ID 位于项目记录 `project.json` 的 `id` 或验收任务的 `project.id`。取值不能用任务 ID 代替。插件不接受路径、仓库地址、镜像、命令或模型提供的授权参数。

```sh
# 位于解压目录，替换为宿主存储根目录和项目 ID
export YZ_ARTIFACTS_DIR=/absolute/path/to/.artifacts
export YZ_ENV_PROJECT_ID='<project-id>'
RUN=environment-plugin/environment-plugin/examples/run.py
python "$RUN" inspect

# 宿主核对计划、工程来源和摘要后才执行下一条命令
YZ_ENV_APPROVED_SHA256='<64 位已批准的 source_sha256>' python "$RUN" prepare
```

原生调用使用 `await tool.invoke({"action": "inspect"})` 或 `await tool.invoke({"action": "prepare"})`。随包示例展示了原生加载、解析和调用。调用结果读取 `ToolOutput.data`。示例最后一行打印 JSON，失败时退出码为 1。证据归档由调用方负责，可将这一行与任务 ID 一并保存。无需 API 密钥。

如需创建最小的本地试验快照，先设置独立的 `YZ_ARTIFACTS_DIR`，再由装有验真的宿主执行以下代码。它只写入快照库。第一行输出是项目 ID，第二行是本次试验内容的摘要。

```python
from yanzhen.verifyagent.projects import save_project

snap = save_project({"index.php": b'<?php echo "ready";'}, "directory", {})
print(snap["id"])
print(snap["source_sha256"])
```

## 结果解释

| 字段或状态 | 含义 |
| --- | --- |
| `schema=yz.environment.v1`、`attempt` | 回执协议及单次调用标识。隔离任务前缀为 `yz-job-<attempt>`。 |
| `inspected` | 清单摘要与工程记录一致。按文件名统计常见声明，`docker_cli_found` 只表示找到命令。此时未逐文件核对源码、未访问 Docker 引擎。 |
| `probe_ok` | 后端重新验证快照文件，启动隔离服务，受管网关返回 2xx，存活检查通过，没有备用探测、告警和已记录的准备缺口。 |
| `partial`、`no_managed_probe` | 备用入口、非 2xx、存活异常、告警或缺少受管网关观测。查阅 `http_status`、`partial_probe`、`running_count`、`service_count`、`issue_count` 和 `warning_count`。服务数包含网关。 |
| `invalid_input`、`unbound`、`invalid_snapshot` | 检查输入、快照绑定和快照库中的清单。 |
| `authorization_required`、`store_mismatch` | 预演尚未授权，或进程已加载另一份存储配置。核对后重启独立宿主。 |
| `backend_unavailable`、`preparation_error` | 检查验真依赖及运行器。只返回异常类型和可识别的原因类别。未知原因保留为 `unspecified`，不会把原始日志发给模型。 |
| `cleanup` | `not_started` 未进入沙箱，`released` 后端报告回收完成，`failed` 或 `unknown` 需要宿主按本次前缀排查。镜像缓存可能保留。 |

`ToolOutput.success` 只对清单检查成功或探测成功且回收完成返回真。环境预演始终返回 `acceptance_verdict: null`，不执行原生测试、不发出交付结论、不保留运行地址。后续业务验收仍需由验真工作流管理自己的环境与证据。

授权按宿主进程绑定，同一进程存续期间可重复预演该摘要。使用独立进程及可信、只读的快照库，避免跨租户复用；有权改写宿主环境或工程记录的进程不受这层绑定约束。依赖下载和容器启动可能较慢，宿主应给预演充足时间。取消等待不保证后台线程立即停止，中断后需检查该次资源。
