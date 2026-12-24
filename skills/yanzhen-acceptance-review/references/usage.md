# 使用与核验

将 `yanzhen-acceptance-review` 目录加入 openJiuwen 智能体的 Skill 目录。在 JiuwenSwarm 中可从本地导入该目录。命令行也可直接执行 `scripts/review_evidence.py`，只依赖 Python 3.10+ 标准库。

可以对智能体说「复核原始和修复版验收报告，说明为什么 pytest 通过时业务仍失败，并检查修复版是否沿用了原标准」，并附上源码验收页导出的两个 JSON。

Windows 下已用 openJiuwen `0.1.19.post2` 和 `filelock 3.32.7` 验证 Skill 发现与 `skill_tool` 读取。该 SDK 搭配 `filelock 4.2.4` 时，本地文件读取出现锁释放错误，可直接用上述命令行方式复核报告。

## 输入

第一份来自「下载验收报告与证据摘要」。可选的 `--retest` 接受直接引用该次运行的复验报告。脚本读取 `frozen` 中的版本、契约与 openJiuwen 暂停回执，读取 `confirmation` 和 `report` 中的确认摘要、恢复证据及观测结果。生成新报告需要运行验真源码验收，现有报告可以独立离线复核。

应在冻结前由交付双方确认可观察的业务要求。例如 GET `/delivery-status` 必须返回 HTTP 200，正文必须精确等于 `ready`。HTTP 200 和正文是两个独立的观察条件，换行与 UTF-8 字节都会影响正文比对。

## 输出

| 字段 | 含义 |
| --- | --- |
| `verification` | `consistent` 代表通过本地证据一致性校验，`invalid` 代表输入或证据有误 |
| `original` 和 `retest` | 每次运行的自测、接口、交付和反例状态，附带契约摘要、确认恢复情况及实测状态码和正文匹配情况 |
| `comparison` | 原运行引用、相同契约摘要、接口判定变化、源码与执行镜像是否改变 |

报告内的摘要用 UTF-8 编码的紧凑排序 JSON 重算，接口正文按原始 UTF-8 字节计算 SHA-256。反例状态依据对照的业务要求和保存的变异观测复算。明确区分报告内部一致性、单个业务契约是否满足和跨版本是否沿用标准。

## 示例

`assets/fixture-before.json` 和 `assets/fixture-after.json` 是 2026 年 12 月 3 日团队在隔离环境中执行内置 Flask 样例获得的完整 JSON 导出。两版自测都只验证 HTTP 200，因此均通过。原版正文为 `stale`，接口验收失败。修复版正文为 `ready`，同一契约下通过，且检出了单独运行的功能回归样例。该结果仅覆盖样例中的一条业务要求。
