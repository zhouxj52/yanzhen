---
name: yanzhen-acceptance-swarm
description: 对同一份验真业务归档，安排业务覆盖和执行证据两个角色独立复核，保留分歧与未验证项。用于跨角色验收报告的交付前复核。发起新验收请使用 yanzhen-business-acceptance。
version: "1.0"
kind: swarm-skill
roles:
  - id: scope
    kind: ai_agent
    purpose: 对照必验项和确认范围，区分项目自测与业务覆盖。
    skills: [yanzhen-business-acceptance]
    tools: []
  - id: evidence
    kind: ai_agent
    purpose: 核对执行终态、复算结果及证据来源，说明未验证部分。
    skills: [yanzhen-acceptance-review]
    tools: []
---

# 验收交叉复核

## Workflow

将 dependencies.yaml 中的两项依赖与本技能并列安装。先由主控用 Python 3.10+ 离线生成核对回执，再将标准输出 JSON 原样作为 SwarmFlow 的 args。不得手填或改写回执。传给模型前确认用户已授权摘要处理。只有主控读取本地文件。

```sh
python3 -I -S "$W/scripts/reconcile.py" "$ZIP" --sha256 "$EXPECTED"
```

$W 是本技能绝对路径。缺少独立摘要时省略 --sha256。若本轮有绑定业务证据且持有原始冻结源码快照，可加 --source 指定快照。退出码 0 仅表示一致性核对成功。没有 SwarmFlow 运行时只汇报离线结果，明确双角色评审未执行。

仓库内已配置 openJiuwen 模型时，可由主控在根目录使用无工具后端。将 ARCHIVE、HASH 和 NEWDIR 替换为本地 ZIP、独立提供的 SHA-256 和尚不存在的输出目录。仅在用户明确允许发送摘要后执行。

```sh
python scripts/review_swarm.py ARCHIVE --sha256 HASH --output NEWDIR --authorize-model-summary
```

其他宿主须为两名 worker 分别关闭继承工具、文件访问、命令执行及外部操作权限。元数据中的空工具列表和提示词无法代替宿主权限控制。若无法确认权限隔离，只运行离线核对。未冻结方案的中断记录保留待定，不调用模型。

## Roles

- [业务覆盖](roles/scope.md) 核对必验项与执行比例。
- [执行证据](roles/evidence.md) 检查证据复算与未验证限制。

## Files

[执行步骤](workflow.md) · [约束](bind.md) · [依赖](dependencies.yaml) · [本地核对](scripts/reconcile.py) · [双角色工作流](scripts/workflow.py)

`collection_flow`、`linked_views` 和 `role_collection` 分别记录接口创建回读、列表与详情对照、跨角色复核结果。样本符合预期仅说明观测一致。证据缺失、对照异常和中断不得补算为通过。

复核时，`relationship_* = matched` 仅计入已核实的记录关联和字段。没有独立依据时，不能据此认定样本语义、整条用例或项目通过。
