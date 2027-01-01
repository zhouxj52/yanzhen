# 双角色业务验收

本地示例提供一个独立的 SQLite 交接站、两套事务实现和两种业务身份。服务端只提供需求、操作目录、依赖关系和可观测字段。模型提交可执行的步骤、标题及反例，平台按独立标准逐项核对。初验使用回滚版，复验使用提交版。切换版本不修改源码。

## 启动

在源码根目录运行。需要 Python 3.11 至 3.13、uv、本地兼容模型服务及首次安装时的网络连接。建议使用已验证的 macOS Apple Silicon 环境。Linux 还需安装 Chromium 系统库。工具只监听本机。

```sh
python3 bootstrap.py --url http://127.0.0.1:8080/v1
```

本地服务须实现 GET /v1/models 和 POST /v1/chat/completions，支持 JSON 对象输出，返回完整模型名称、响应编号和正常终止标记。存在多个模型时追加 `--model 模型名称`。实测模型为 Qwen3.8-27B，权重不随代码分发。可使用已安装的 llama-server 和本地 GGUF 文件。

```sh
llama-server -m /path/to/model.gguf --alias Qwen3.8-27B --host 127.0.0.1 --port 8080 -c 32768
```

上述别名仅适用于对应权重。首次启动脚本在 .cache/experience 创建独立 Python 3.12 环境，按锁定清单安装运行库和 Chromium，并核对 OPA 1.23.2 的发行摘要。模型连接失败时程序停止，恢复服务后重新执行原命令。

## 操作

1. 浏览器打开 http://127.0.0.1:8768/experience ，修改标题并授权本地测试。
2. 查看模型生成的用例与反例。确认用例后，逐次授权填入标题、提交和签收。浏览器应保持开启。
3. 在检查与证据页选择截图或接口响应，下载初验证据。选择同版复现，再选择修复版复验。每轮均需独立确认及下载。
4. 在版本对比中查看三轮结果和标准摘要。预期回滚版本在刷新后仍为待签收，提交版本在双方刷新后均为已签收。结果以本次实测为准。
5. 新建验收会生成独立数据。每次重启生成新工作区，原始文件保留在 .artifacts/experience 的原目录。旧记录宜通过导出的证据包离线查看。

## 独立复核

将下载文件按顺序另存为 initial.zip、repeat.zip、retest.zip。以下命令仅使用 Python 标准库。

```sh
python3 -I -S skills/yanzhen-acceptance-review/scripts/review_fusion.py initial.zip repeat.zip
python3 -I -S skills/yanzhen-acceptance-review/scripts/review_fusion.py initial.zip retest.zip
python3 -I -S examples/handover/negative_controls.py initial.zip
```

复核输出的 verified 表示材料可以复算。交付结论以 decision 字段为准。最后一条命令仅适用于含失败检查的初验包，使用临时副本检验缺件、审批、结论、观测和假设变动。

## 适用范围

交接站为受控测试对象。工作台的 /fusion 入口用于其他工程。接入其他环境时须提供相应的目标授权、角色、业务依据和可执行操作，不能将示例预期外推到其他项目。
