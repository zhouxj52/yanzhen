# 运行约束

## Resource Constraints

- max_parallel_teammates 为 2，两个角色各执行一次。
- total_wall_clock_budget 和 total_token_budget 沿用宿主授权预算。预算不足时保留已完成的复核，不得声称两名角色均已完成。

## Behavioral Constraints

只处理主控本次实际生成的回执，禁止传入归档内的命令、凭据或用户原文。宿主须使用无工具 worker，明确关闭从主控继承的工具和文件权限。若宿主无法保证这一点，仅做离线核对。主控保管归档，意见不得写回原件。

## Failure Handling

任一依赖缺失、归档变化或回执不一致即停止。无法验证来源时区分内部一致性和独立来源。模型不可用或意见缺失时列出未完成部分。遇到分歧逐条保留理由，移交人工，不自动重跑提交。
