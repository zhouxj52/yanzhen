# 安装与复核说明

## 独立使用

完整复制 `yanzhen-acceptance-review/` 目录，保留 `SKILL.md`、`scripts/`、`references/` 和 `assets/`。无需完整项目、数据库、模型或网络。脚本使用 Python 3.10+ 标准库。以下命令在该目录运行，Windows 可将 `python3` 换成 `py -3`。

```sh
python3 -I -S scripts/review.py --self-test
python3 -I -S scripts/review.py assets/fixture-before.json --retest assets/fixture-after.json
```

自检应返回 `self_test=passed`。其中有两份实际导出的源码验收报告和两项本地构造的反例。第一项把业务失败改为通过并重算报告摘要，复核器应拒绝该报告。第二项模拟方案冻结前取消的 ZIP，预期保留 `inconclusive`。自检不会创建真实验收任务。

## 在智能体中使用

按 [openJiuwen Agent Skills](https://github.com/openJiuwen-ai/agent-core/blob/develop/docs/en/2.Development%20Guide/Advanced%20Usage/Agent%20Skills.md) 注册本地目录。保留与 `name` 同名的文件夹和根目录的 `SKILL.md`。如需分发，请按 [Agentic Hub 发布指南](https://swarmskills.openjiuwen.com/publish-guide) 选择 Skill 类型，排除缓存、临时文件和用户报告。使用者也可以仅在本地加载。

openJiuwen `0.1.19.post2` 配合 `filelock 3.32.7` 已验证目录发现和 `SkillTool` 文本读取。复核还需要宿主提供本地 Python 执行能力和读取指定证据的权限。若只提供文本读取，可从命令行独立运行脚本。

示例请求为「请复核附件中的两份验真报告，解释初验时 pytest 通过但业务失败的原因，并核对修复版是否沿用原标准。」

## 复核融合工作台 ZIP

```sh
python3 -I -S scripts/review.py "初验.zip"
python3 -I -S scripts/review.py "初验.zip" --retest "复验.zip"
python3 -I -S scripts/review.py "初验.zip" --source "初验快照" --retest "复验.zip" --retest-source "复验快照"
```

脚本直接读取压缩包，对照清单、冻结方案与实际记录核验已有材料。方案冻结前就取消或中断的任务只能核实状态。仅有项目原生测试或部分业务观察时，保留局部结果。具备 Web 证据时再核验断言、策略与门禁计算值。

| 字段 | 如何使用 |
| --- | --- |
| `initial.decision` | `allow` 或 `reject` 只针对归档中冻结的验收范围。`inconclusive` 表示无法据此放行 |
| `initial.verified` | 有可复核的 Web 业务断言且无执行错误时为真。即使为真也要另查门禁判定 |
| `native_review`、`scoped_observations` | 原生测试摘要、独立业务观察。保留失败与受阻状态 |
| `checks`、`blocked_checks` | Web 断言结果和出现执行错误的检查。工具异常需单列 |
| `trial_archives` | 随包复核的复现实验原件数。为零或缺少该字段时，不声称已复核复现实验原件 |
| `changed` | 同一契约、策略和初复验关联下发生变化的 Web 断言。为空时仍须单独报告各自门禁 |

仅对自动验收且含 Web 或已绑定命令、发布、查询等业务契约的 ZIP 使用快照选项。提供接入时保存的精确快照，文件集合与字节均须一致，不可用当前分支工作区替代。脚本核对文件清单及归档中的对应引用。缺少快照时可以复核包内关联，但应明确 `snapshot_checked=false`。若指定快照后核验失败，保留失败原因，不得去掉参数后改报成功。

## 复核源码验收 JSON

从源码验收页下载「验收报告与证据摘要」。脚本核验冻结计划、openJiuwen 确认及恢复回执、原生测试计数、业务观察与反例状态。HTTP 状态码和 UTF-8 正文字节分别判断，空格与换行也会改变正文摘要。双报告复验要求两次均已完成、原运行 ID 直接关联且契约摘要一致。

`assets/fixture-before.json` 与 `assets/fixture-after.json` 来自团队 2026 年 12 月 3 日运行的内置 Flask 样例。业务要求为 GET `/delivery-status` 返回 HTTP 200 且正文精确等于 `ready`。两版 pytest 都只核对 200。

| 观察 | 初验 | 复验 |
| --- | --- | --- |
| 自测及实测状态码 | 通过，200 | 通过，200 |
| 正文摘要与契约 | 不匹配，样例正文为 `stale` | 匹配，样例正文为 `ready` |
| 业务与交付 | `fail` | `pass` |
| 反例 | `no_passing_control`，无正常通过对照 | `detected`，检出该项功能回归 |

`comparison` 显示源码变化、执行镜像未变。该样例只覆盖一个接口。真实报告一般只存正文摘要，无法从摘要直接还原正文。反例 `survived` 表示未检出，`inconclusive` 表示不能确认。未请求、无可用变异、缺少正常对照和执行受阻均按原状态保留。

## 证据来源与兼容性

可传入从独立台账取得的 64 位十六进制摘要，例如 `--expect-sha256 "$INITIAL_SHA256"` 和 `--expect-retest-sha256 "$RETEST_SHA256"`。在 `inputs.initial` 和 `inputs.retest` 查看整份文件的 `sha256` 和 `expected_digest_checked`。只有台账来源独立可信，才能据此确认手头文件与登记版本一致。复核不会重跑业务，也无法证明导出人身份。

统一入口 `scripts/review.py` 按内容识别格式。成功向标准输出写 JSON，证据错误向标准错误写 JSON 并退出 2，命令行参数错误显示用法并退出 2。旧入口 `review_evidence.py` 和 `review_fusion.py` 保留原有参数与输出，使用统一入口时初验字段均为 `initial`。
