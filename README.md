# 验真 Yanzhen

把需求变成验收标准，实际执行检查，发现缺陷后提供证据和可复现步骤。

## 评审体验

[本地启动、业务验收与证据核验](examples/handover/README.md)。在源码根目录运行 `python3 bootstrap.py --url http://127.0.0.1:8080/v1`，本机模型服务须事先启动。

## 工程交付验收（AcceptAnything）

从首页进入「交付验收」或直接打开 `/fusion`。选择公开仓库后，可指定分支或完整提交号。工作台记录源码版本、独立需求出处、模型草案、可执行用例和逐步证据。需要手工审阅契约与操作计划时，可从首页进入「通用验收 Agent」。

[openJiuwen 组件与安装说明](docs/生态使用与贡献说明.md) · [环境预演 Plugin](integrations/environment-plugin/environment-plugin/README.md) · [业务验收 Skill](skills/yanzhen-business-acceptance/SKILL.md) · [离线证据复核 Skill](skills/yanzhen-acceptance-review/SKILL.md) · [双角色 SwarmSkill](skills/yanzhen-acceptance-swarm/SKILL.md) · [只读 MCP](integrations/acceptance-mcp/README.md)

在 Python 3.12 虚拟环境中，从仓库根目录启动工作台。以下示例使用 macOS 或 Linux，默认关闭模型调用。

```sh
python -m pip install -e '.[test,openjiuwen]'
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.cache/browsers"
python -m playwright install chromium
YZ_ENABLE_MODEL=0 yanzhen serve --port 8767
```

打开 <http://127.0.0.1:8767/fusion>。要执行公开仓库自动验收，还需按[环境准备与复核说明](docs/fusion.md#本机启动与复核)配置 Git、Docker、执行器镜像、OPA 和可用的云模型。仅对有权测试的仓库发起任务，提交前确认允许下载依赖、隔离执行及向模型发送文档摘录。

**判读结果**：模型草案只说明拟验证的行为。复核时，从用例查看实际执行的操作、预期结果和返回证据。若只验证了页面可访问，业务结果仍待验证。环境受阻或缺少独立判据的项目单独列出，不能据此签发交付通过结论。详见[业务流程编排与验收边界](docs/业务流程编排与验收边界.md)和[环境还原、用例复核与 Codex 模型配置](docs/环境恢复与独立用例设计.md#环境还原与业务设计并行)。

## 原有演示与验收工作台

1. **完成前端工作台**：项目概览、验收工作台、运行记录、证据中心、使用指南，适配电脑和手机。
2. **打通验收流程**：输入需求 → 生成契约 → 人工审阅并冻结 → 执行检查 → 查看结果和证据。
3. **接入两个目标**：内置报销系统，以及固定版本的官方 TodoMVC 任务管理示例。
4. **实现真实执行与取证**：使用浏览器和接口检查，保存截图、请求响应及脱敏后的执行轨迹，区分通过、缺陷、受阻和待澄清。
5. **实现缺陷精简复现**：支持四类缺陷，每次删减都在新环境重新执行，最后独立确认两次，并提供复现脚本。
6. **增加证据冲突识别**：识别“保存成功但查询不一致”“新增可见但刷新丢失”。
7. **增加修复标准保护**：审查受限执行计划，拦截放宽断言、更换身份和跳过检查；不会自动应用候选。
8. **补齐基础框架**：任务排队、并发限制、取消、重启恢复、证据 ZIP 下载及完整性校验，提供 CLI 和七个 MCP 工具。

## 原有演示的验证记录

- 原版回归中 55 项自动化测试通过，模型接口测试使用模拟响应。
- 报销系统七个受控场景回归通过，整组缺陷重放结果一致。
- TodoMVC 原版：2 项通过、1 项刷新保留失败；本地修复对照版：同一契约下 3 项通过。
- TodoMVC 复现方案由 4 步缩为“新增任务 → 刷新页面”2 步，两次独立确认和下载脚本执行通过。
- 前端电脑/手机流程、MCP 联调、证据下载与校验通过。

以上为已有工程验证记录，不代表真实项目检出率或模型效果。

## 怎么运行

**推荐先看演示：**双击项目目录中的“启动演示.cmd”，或运行下面命令：

```powershell
& D:/openjiuwen/scripts/demo.ps1
```

打开后点击“开始真实演示”。演示剧场按五幕展示：定义标准 → 实际执行 → 刷新前后证据 → 精简复现 → 同标准验证修复。支持自动讲解、章节回看、专注模式和修复标准审查；浏览器执行和证据均来自本地真实运行。默认采用离线规则，也可选择已配置的 DeepSeek / Qwen API 解析需求。

已有环境直接启动：

```powershell
& D:/openjiuwen/scripts/start.ps1
```

启动后打开 http://127.0.0.1:8765 。首次安装先运行 D:/openjiuwen/scripts/bootstrap.ps1，需要 Python、uv 和网络。

## 使用 DeepSeek API

在项目本地 .env 中加入以下配置，填入自己的密钥后重启服务，在工作台“分析方式”或演示剧场“需求解析方式”选择 DeepSeek。密钥不会发送到浏览器，不要提交到 GitHub。

```dotenv
YZ_ENABLE_MODEL=1
YZ_DEEPSEEK_BASE_URL=https://api.deepseek.com
YZ_DEEPSEEK_MODEL=deepseek-flash
YZ_DEEPSEEK_API_KEY=填入你自己的密钥
```

DeepSeek 负责把需求整理为受校验的契约，执行和取证继续由本地引擎完成。接口异常会明确报错，不会静默切回离线结果。模型名按 [DeepSeek 官方文档](https://api-docs.deepseek.com/)和账号可用型号配置。当前已验证请求协议和错误处理，尚未使用真实密钥联调。

## 当前边界

大模型调用默认关闭；尚未支持任意网站接入、自动修改产品代码，以及完整 JiuwenSwarm 与真实模型联调。当前精简只覆盖两个适配目标中的四类缺陷。

代码、依赖、缓存和运行产物均位于 D 盘。开源复用归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
