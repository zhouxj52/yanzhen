# 验真与 AcceptAnything 交付验收实测

[D066 环境恢复与独立用例设计](./环境恢复与独立用例设计.md)

2026 年 12 月 23 日 · 融合开发记录 D053–D056

## D056 分批执行与多角色验收

沿用下方 D055 的公开仓库入口。固定版本时在请求中设置 `ref_kind=commit` 和 `ref`，后者填写完整提交号。自动流程仍需要本机 Docker、可用的 openJiuwen SDK、OPA 与已配置的免费云模型。恢复失败需要明确发起新任务，历史证据不会被覆盖。

### 验收范围如何确定

- 先读嵌套文档、协议和示例。将框架路由、页面链接、控件与文档规定的角色和行为相匹配。实现信息用于确定地址、动作和取值位置，预期由文档约束。未映射的文档接口、路由清单、排除原因与可执行用例分别展示。框架路由可能含动态参数、语言前缀和重复项，不能拿来当验收覆盖率分母。
- 一个用例使用一个稳定的需求编号。跨角色验收要求双方在同一个共享空间中有明确的权限依据，创建方写入本轮唯一数据，读方在独立会话中核对。Django 登录态由测试框架建立，未覆盖密码或单点登录链路。安装表单采用本次环境专属账号。会话值只在运行期使用，端点或角色不匹配时拒绝使用。
- Django 适配读取管理入口、设置、测试依赖和仓库声明的兼容环境。PHP 可用数据库配置样例启动 MariaDB，按本地安装说明创建临时站点。前端按工作目录分别记录依赖与构建结果。测试主体只在隔离环境运行，源码快照不回写。多入口项目、未支持的依赖、需要外部账号和缺少明确预期的行为仍有覆盖缺口。

### 批次、判定与复核

1. `plan.batches` 保存每批编号、需求、已生成和未生成项。按工作量及批宽切分，每批最多 8 项，溢出从下一批继续。每个需求单独规划，模型仅能选择已发现的操作、依赖和候选数据。结构错误允许一次纠正。已经发出但结果未知的请求不自动重放。
2. 自动仓库模式不再按用例总数、动作总数、需求总字符或固定任务时长截断。保留单条操作约束、超时、并发和隔离资源边界。模型缺项进入开放问题，单条执行超时标记受阻，其他独立检查继续。目标或冻结摘要变化时停止。批次共享本次临时后端，浏览器和 HTTP 客户端在不同用例间重新建立。
3. 通过、未通过、受阻、跳过、工具异常分别记录。原生断言失败与角色差异需要复核，不能由条数推算独立缺陷。门禁只对冻结范围有效。存在执行缺口时即便某些用例失败，门禁也可能为 `inconclusive`，仍不得放行。
4. 从证据页下载归档，用 `python skills/yanzhen-acceptance-review/scripts/review_fusion.py 归档.zip --source 对应的源码快照目录` 复核批次、身份、动作、判据、原文与文件摘要。省略源码目录时仅复核归档内部一致性。保留初验、修复与复验的独立编号，避免把环境失败覆盖为成功。

### 实测边界

在五个公开仓库上分别验证框架路由与跨身份写后读、员工和管理员的访问差异、安装与登录态、工单队列创建以及多服务检索。另用 205 条合成需求和本机 HTTP 服务检验 26 批的连续性，故意让第 87 项无法生成、第 109 项返回错误，最终仍执行到第 205 项。后者不经过真实模型，不计入仓库验收。超大项目的耗时与存储占用仍取决于模型配额、镜像构建、逐项核验和证据写入。

## 用书面要求核对接口返回值

在公开仓库自动验收的“必验要求”中，逐行填写独立于实现、事先确定的要求。也可通过请求字段 `brief` 提交。以下仅演示格式，实际路径、状态、字段、值和初始数据以产品约定为准。

```text
[R1] GET /catalog 返回 200 且 JSON /items/0/state 等于 "open"
[R2] GET /status 应返回 200 且 JSON /ready 等于 true
[R3] GET /totals returns 200 and JSON /count equals 3
```

每行生成一条用例，通过同一次匿名 GET 的回执核对状态码和一个 JSON Pointer 字段。字符串须用双引号，支持整数、布尔值和从零开始的数组下标。数字 1 与布尔值 true 有别。反例扰动仅验证比较器，不计为已执行的反向业务操作。只有在初始状态与预期有明确约定时才应填写这些值，现场响应和接口示例不能代替要求。

仅对隔离仓库环境启用。带查询参数、凭据、额外条件、动态占位符或写操作的句子不会降级为仅检查状态码。相互矛盾的书面要求保留冲突。服务异常、无法解析的响应或已脱敏的目标字段保留为受阻。归档复核会核对原文、目标、字段类型、同次响应、比较器对照及必验项总数。范围确认仍单独生效。

## D055 公开仓库自动验收

打开 `/fusion`，在「新建验收」中选择「从公开仓库自动验收」。提供有权测试的公开仓库 HTTPS 根地址，确认允许下载依赖、隔离执行和发送公开文档摘录给所选免费云模型。可选分支或完整提交。无需预先启动被测站点、上传用例清单或编写项目脚本。自定义站点和本地路径入口保持原有的人工审批流程。

可在已按上文启动的本地服务上提交同样的请求。以下为接口格式，替换示例中的组织和仓库名称。

```sh
curl -fsS -X POST http://127.0.0.1:8767/api/fusion/jobs \
  -H 'Content-Type: application/json' \
  -d '{"repository":"https://github.com/owner/repository","authorized":true}'
```

从响应取得 `id` 后，查看 `/fusion?job=<id>&tab=flow`。状态与证据入口分别为 `GET /api/fusion/jobs/<id>` 和 `GET /api/fusion/jobs/<id>/archive`。工作流结束后读取 `decision`。任务结束只表示本轮执行已终止。

### 从仓库到执行记录

1. **接入与隔离**。匿名解析 github.com 或 gitlab.com 的分支，冻结完整提交和文件清单。临时网络、只读源码、可写临时目录与这次任务绑定。依赖构建使用平台维护的 Dockerfile 和静态依赖声明。运行时不向目标提供宿主凭据，不直接在主机执行项目的 Compose、安装脚本或文档命令。下载依赖需要联网。镜像缓存命中情况和实际镜像 ID 随方案保存。
2. **环境准备**。从受支持的 Compose 服务、Uvicorn 入口、Vite、单一 Go 主程序与端口声明中识别启动方式。可连接受控的关系库、缓存、向量库和对象存储。公开库和 CLI 使用隔离调用器执行文档中的受限示例。调用器只接收已编译的输入与编号，期望值留在验收端。
3. **发现与取证**。分开记录 OpenAPI 中发现的操作、浏览器可见控件、文档中可核对的要求和未映射项。接口签名用于绑定，说明文档、协议约束、附带输入和预期输出的样例提供判据。对写入后回读、审批、幂等、工具调用、函数返回和终端交互等可识别关系生成候选检查。测试数据和场景假设单列。实现返回值不得补写为期望。仓库自带文档可能与实现一起发生偏移，关键业务仍需外部签认的需求。
4. **openJiuwen 规划与确认**。逐项发送需求片段、候选操作与前置关系，适用时附上合成样本选项。模型选择步骤、输入并设计反例。本地校验动作依赖、引用、定位器、返回类型和断言绑定。模型不控制判定规则。模型未给出有效方案时保留缺口。自动确认限本任务创建的隔离实例及已冻结动作，每项写入有独立回执。
5. **分项执行**。原生构建和自测独立记账。支持解析 pytest、JUnit、Node TAP、Go JSON 和子测试记录。执行缺口、预期失败、主动跳过、测试选择器排除和业务失败分别记录。按身份绑定上游标识，采集 HTTP 响应、独立回读及界面证据。某个项目检查失败后继续执行可用业务动作。部分外部服务依赖按示例配置和同名跳过原因分列。
6. **核验与回收**。核对冻结摘要、原文引用、实际动作、观测值、原生退出码与 OPA 判定，记录环境差异并回收临时资源。缺少必要依据、有效执行或完整观测时不给出通过结论。允许放行仅对本次已冻结的范围有效。重新自动验收会按原提交新建任务，重新规划可能生成另一套样本。

### 复核方法

```sh
python3 skills/yanzhen-acceptance-review/scripts/review_fusion.py evidence.zip
python3 skills/yanzhen-acceptance-review/scripts/review_fusion.py evidence.zip --source .artifacts/verifyagent/projects/<project-id>/source
```

第二种方式还会将本地快照与归档中的文件清单逐项比对，并按引文起止行重新读取原文。使用平台保存的精确快照目录，不含 .git、下载缓存或后续构建产物。verified 说明所检查的材料相互一致，不能替代独立来源认证，也不代表门禁放行。

### 支持范围

当前仅自动接入公开 HTTPS 仓库，含子模块、符号链接、动态安装逻辑、缺少入口或缺少业务说明的仓库可能无法完成。当前单批最多 15 条需求、60 个动作、100 项检查，超出部分记录为覆盖缺口。依赖源、系统架构、浏览器和模型可用性会影响实际覆盖。版本替代需查看环境警告。生产鉴权、真实付费接口、人工签批和生产数据不在自动验收范围内。

## D053 隔离测试站验证

在验真原有工作空间增加「交付验收」，入口为 `/fusion`。一次任务关联原始需求、可执行方案、审批、项目自测、业务观测和门禁判定。初验发现「提示成功但数据没有保存」，对照复验沿用原标准验证。两个版本均来自原仓库随附的隔离测试站，未修改其代码。现场验证覆盖一个匿名 Web 业务流程，暂不能据此判断任意仓库可直接上线。

| 组件 | 版本与职责 |
| --- | --- |
| 验真 | [开发分支基线 b38f55f](https://github.com/zhouxj52/yanzhen/tree/b38f55ff2478346f539f8acfd48b3ed9c3170a0e)，本地分支 `fusion/openjiuwen-acceptance`。提供执行器、审批、原文覆盖、复现和浏览器证据。 |
| AcceptAnything | [基线 ae0bcbf](https://github.com/pythc/AcceptAnything/tree/ae0bcbfab13f80746eec333b684e8400419e1775)。复用 `acceptance/results.py` 和 `acceptance/integrations/gates.rego`，适配 Git 接入、JUnit 解析、规则计算及 OPA 调用。融合模块位于 `yanzhen/acceptanything/`。 |
| openJiuwen | SDK 0.1.19.post2。工作流在 confirm 节点以 INPUT_REQUIRED 暂停，使用 InteractiveInput 恢复同一会话。模型规划也在 SDK 工作流节点执行。 |
| 云模型 | [OpenBMB MiniCPM5-15B-A2.5B 演示空间](https://huggingface.co/spaces/openbmb/MiniCPM5-15B-A2.5B-Demo)。通过公开端点匿名访问，校验健康接口返回的模型名称和 SSE 完成事件，记录事件 ID、输入输出摘要、候选方案和耗时。上游没有提供用量账单。 |
| 执行与门禁 | Chromium 和 Playwright 实际操作，Docker 离线执行项目检查，OPA 1.23.2 根据规则和覆盖情况作出范围内判定。 |

## 操作与证据

验收要求为「在备注输入框填写『验收-8139』，点击保存后页面应显示保存成功，刷新页面后当前内容仍为『验收-8139』，独立查询接口返回的备注也必须是『验收-8139』。」

1. **接入项目**。对允许目录或远程地址建立只读快照。分支在接入时解析为完整提交，执行时校验快照文件摘要与镜像 ID。没有提供源码时，只验收提交的 Web 范围。
2. **设计用例**。只读发现控件及用户指定的接口说明。模型提出操作、检查、反例和需要澄清的问题。操作引用已有控件，期望值回指原文。模型无权运行任意代码或直接决定验收结果。校验失败最多允许两轮修订。可执行部分可以单独审批，未解问题保留并阻止放行。
3. **审批计划**。计划摘要包含测试目标、输入、动作、源码快照、门禁规则和策略摘要。审批后冻结标准，写入动作逐次确认。本次由 Playwright 在隔离测试站模拟审阅操作，未做真实多人签批。服务重启会将未结束任务标为中断，避免重放写入。
4. **项目自测**。随附站的两条 pytest 基线由融合层提供，分别核对接口和页面可访问。通用接入可识别 pytest、Node 内置测试、根目录 npm build 和 Python wheel 构建。镜像或依赖缺失会留下缺口。原生测试报告只保留脱敏摘要、报告指纹和退出码。
5. **业务执行**。按已批准动作填写、保存、刷新。底层使用验真固定动作执行器，报告中的 manual 表示执行方式。用例设计来源见 `workflow.json` 中的 design_origin、model 和 design_review。复验沿用上次标准，不再生成用例。
6. **核验证据**。提交后马上获取提示，刷新后分别从页面和独立 GET 接口读取。隔离复现只对随附站、单用例和明确授权的写入开放。检查计划、动作、审批、观测及证据包摘要相互对应。
7. **发布门禁**。将项目自测和业务断言归一，计算失败数，再交由 OPA 判断。存在缺口、工具异常、审批变化或证据不完整时均不放行。未对真实代码托管平台写入发布规则。

## 实际运行

| 检查 | 缺陷版初验 | 正常版复验 |
| --- | --- | --- |
| 两条可访问性基线 | 2 通过 | 2 通过 |
| 点击保存后的页面反馈 | 保存成功 | 保存成功 |
| 刷新后的页面回读 | 空字符串 | 验收-8139 |
| GET api/note 的 /note 字段 | 空字符串 | 验收-8139 |
| 门禁 | reject，3 通过、2 失败 | allow，5 通过 |

初验 **b548c8bc612346cca4c09ace538b7755**。云端实际请求两次，事件编号为 `1d424559a99b4a3e8c120b0f251aa1e4` 和 `3b2492c8f6b448afa50cdc8f6b3d7c60`。首稿把状态提示安排在最终观测，平台要求修订。冻结方案把提示绑定至点击动作，刷新后才读取持久化结果。两条不符断言归入同一用例，确认一个业务问题。六次试验中，一次建立失败基线，三次删减动作后无法满足执行约束，两次重复确认同一失败指纹。未证明全局最小复现步骤。

复验 **81f23b9861634e3d9984bc77d97ddeff**。采用随附正常版本，模型请求零次。初验与复验各保留 15 条执行证据，标准摘要相同，均为 `4a54d8bfc4398e370006d141dd1fcb22be0dee01bd5e15cf09418f796f4a82f6`。两个环境和审批回执独立记录。此结果只覆盖以上需求。

漏测对照 **9548c91903434a52a6a471f98a1f994b**。显式选择人工用例，在保存要求之外新增「用户可下载 PDF」。执行的四项均通过，第二条需求缺少检查，门禁返回 inconclusive。该任务单独验证覆盖判断，未计作模型成功。

### 遇到的问题及修订

- 一轮模型设计额外选取无依据的接口，导致观测受阻。原任务 `446a752ccefb40098827de3d7e0ae30d` 保留待定。新增路径、字段与重复回读校验，给出具体修订信息。旧草案在新校验下被拒绝。非结构化说明仍可能需要人工补充。
- 免费服务出现过连接中断，两次健康检查失败均没有发出推理请求。保留未完成记录。未配置本地或付费模型兜底。只允许向公开演示端点提交可以公开的需求、控件及接口说明。不要填入内部业务数据。
- GitHub 公开仓库 octocat/Hello-World 已从 master 解析并检出 `7fd1a60b01f91b314f59955a4e4d4e80d8edf11d`。这里只核实远程接入。GitLab 的实际连接在 TLS 阶段失败。尚未完成 GitLab、私有仓库和大体量项目的实机验收。
- Node 隔离样本中，构建成功与退出码 1 的两次运行均继续执行独立测试。失败构建归为待核对。Python wheel 构建适配器尚未在复杂项目上验证。没有运行额外安全扫描。
- 选定的八组回归测试通过 98 项，因未安装 JiuwenSwarm 跳过 2 项。三页分别在 1440、390、320 像素宽度核对，打开了动作截图并核对下载摘要。未做长时间稳定性或多人隔离验证。

## 本机启动与复核

从融合分支源码根目录运行，需 Python 3.12、uv、Git、Docker 和 OPA 1.23.2。默认使用本机两个回环端口，启动前应保证端口空闲。以下命令在 macOS 环境使用。

```sh
uv venv --python 3.12
uv pip install -e '.[openjiuwen,test]'
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.cache/browsers"
.venv/bin/python -m playwright install chromium
docker build -t yanzhen-python-runner:1 scripts/source-runner
docker build -t yanzhen-python-web-runner:1 scripts/fusion-runner
.venv/bin/python -m uvicorn examples.verifyagent.app:app --host 127.0.0.1 --port 8771
```

实测基础镜像使用 `--build-arg BASE_IMAGE=ghcr.io/astral-sh/uv:python3.12-trixie-slim`。如需 Node 测试，事先准备 node:22-alpine。另开终端，在同一目录启动单进程工作台。

```sh
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.cache/browsers"
export YZ_PORT=8767 YZ_VERIFY_ALLOWED_ORIGINS=http://127.0.0.1:8771
export YZ_ENABLE_MODEL=1 YZ_OPENJIUWEN_MODEL_PROVIDER=openbmb_free
export YZ_OPA_BIN="$(command -v opa)"
.venv/bin/python -m uvicorn yanzhen.app:create_app --factory --host 127.0.0.1 --port 8767
```

浏览器打开 `http://127.0.0.1:8767/fusion`。新建验收，选择隔离站 A 和公开云模型，填写测试值，审阅原文与执行方案，按需勾选隔离复现。确认本次操作后查看缺陷和证据。使用「按原标准复验」选择站点 B。自定义站点需要明确配置 YZ_VERIFY_ALLOWED_ORIGINS，本地路径由 YZ_PROJECT_ALLOWED_ROOTS 指定，多个根目录以分号分隔。仓库导入与测试地址可以分别指定，未验证线上构建产物确实来自该提交。

离线包中 `evidence` 包含三份原始导出，`screens` 保存实拍页面，`validation` 保存回归、浏览器、OPA 重算与反例结果。在解压目录执行以下命令。

```sh
python3 review_fusion.py evidence/initial.zip evidence/retest.zip
python3 review_fusion.py evidence/gap.zip
```

独立脚本使用 Python 标准库，校验内外清单、冻结摘要、审批、动作、观测、复现实验与门禁。实测拒绝调换顺序、同包冒充复验、五类文件被改写以及篡改审批再计算外层摘要，共八个反例。摘要用于检测一致性，不能替代外部签名或第三方时间戳。涉及未完成观测时，应查原始回执，不能把复核失败解释为业务缺陷。

## D054 · 混合仓库与多步业务

输入包括独立验收要求、可访问的测试地址、Git 提交或授权本地路径。测试环境由操作者启动。后端在接入时选择只读快照和已准备好的依赖镜像，运行前冻结镜像 ID。平台不会按仓库名推断业务动作，也不会在目标仓库里安装依赖或修改构建脚本。

### 准备依赖

以下步骤从融合仓库根目录执行。设置 TARGET 为已核验的源码目录，WEB 为带有 package-lock.json 的实际前端目录。分别使用空的临时目录。只在受信的准备环境中使用经检查的清单。确认索引、下载地址、依赖来源和可选组适用后才构建。不要复制 .env、用户配置或凭据。Python 清单取 pyproject 的静态依赖、所有 extras、构建依赖以及 pytest 和 pytest-asyncio，不能替代通用锁文件解析。包含互斥组、本地引用、动态依赖或仅提供源码包的项目需要独立核实环境。

```sh
PYDIR=$(mktemp -d)
JSDIR=$(mktemp -d)
.venv/bin/python -c 'from pathlib import Path; import sys; from yanzhen.acceptanything.native import python_manifest; sys.stdout.buffer.write(python_manifest(Path(sys.argv[1]).read_bytes()))' "$TARGET/pyproject.toml" > "$PYDIR/requirements.txt"
cp "$WEB/package.json" "$WEB/package-lock.json" "$JSDIR/"
# 审阅临时目录中的依赖后再执行以下命令
docker build -f scripts/fusion-runner/Dockerfile.python -t "yz-deps:py-$(shasum -a 256 "$PYDIR/requirements.txt" | cut -c 1-12)" "$PYDIR"
docker build -f scripts/fusion-runner/Dockerfile.node -t "yz-deps:js-$(shasum -a 256 "$JSDIR/package-lock.json" | cut -c 1-12)" "$JSDIR"
```

安装和验收分开。npm 使用 ci 并禁用安装钩子，执行时比对锁文件。Python 构建 Wheel，读取项目自带 pytest 配置。每个含 build 脚本的 npm 子目录分别显示构建结果。未知构建错误、环境缺失和未取得完整报告均不放行。只有事先声明的外部变量名与 JUnit 跳过原因「变量名 not set」一致的项目会分列，保留原始身份和原因。复验不得改变排除范围。

### 新建多步任务

在「新建验收」选择云模型，测试地址必须属于已授权的测试环境。在「多步业务与外部依赖」提供 JSON 目录。以下为合成示例，配套需求为「提交并确认成功。」。独立约定是操作完成后响应中的 count 等于 5。示例仅用于说明数据结构。

```json
{
  "operations": [
    {"label":"提交","action":{"id":"new","kind":"http_request","method":"POST","url":"docs","json_body":{"title":"internal"}}},
    {"label":"确认","intent":"确认","action":{"id":"commit","kind":"http_request","method":"POST","depends_on":["new"],"url":"docs/{{new:/id}}/commit"}}
  ],
  "checks": [
    {"criterion":"成功","expected":5,"probe":{"id":"count","source_type":"response","pointer":"/body/count"}}
  ]
}
```

模型按需求原文、操作标签、意图和前置关系选步骤并设计反例。请求内容、定位器、期望值保留在本地。意图与判据使用原文片段，避免泛词误匹配多个动作。公开模型仅用于适合公开的文字。当前目录模式支持匿名主体，每批最多 15 个需求片段。没有可用动作或独立判据时列为待澄清，不能静默放行。每次写入均须匹配冻结方案和本次审批。

同一用例中的动态路径段或表格单元格可以引用该身份已成功的上游 HTTP 响应字段。row_cell 按内容精确匹配，row_button 在对应行查找指定按钮。检查点通过 phase=checkpoint 配合 after_action 与 after_action_id 绑定。response 从已有回执读值，http_json 则发起单独的 GET 回读。非成功的终态 HTTP 响应保留状态码，连接失败和前置操作失败保留为执行缺口。布尔值、字符串与数值分别比较。归档中可以从每条要求查看动作、检查结果、引用和原始观测。离线复核只需 Python 标准库。

```sh
python3 skills/yanzhen-acceptance-review/scripts/review_fusion.py /path/to/evidence.zip
```
