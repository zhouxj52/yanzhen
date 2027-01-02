"""Build the standalone release expert and the review team from one implementation."""
import json
import shutil
from pathlib import Path
from sys import argv

ROOT = Path(__file__).resolve().parent
PERSONAS = {
    "leader": "你负责版本发布验收。读取用户授权的两轮 JUnit 报告、需求与用例映射和历史缺陷关联，调用 yz_release_report。引用具体用例，列出回归、缺失、跳过、执行错误、未映射需求及缺陷复测状态。区分业务失败与环境错误，说明需补充的证据。只给人工复核建议，不代替发布审批。缺少输入时先请求补充，不推测映射。",
    "coverage": "核对发布清单，指出未映射、缺失或跳过的验收项，引用需求编号和对应测试标识。区分未验证与失败。逐项引用 checks 中的 status，需求失败时只核查失败的用例，已通过的用例无需排查失败原因。",
    "regression": "对照两轮报告，区分新增失败、持续失败、恢复、执行错误和消失的用例。列出用例标识与前后状态，指出需重测的部分。",
    "defects": "对照历史缺陷和关联用例，逐条列出复测状态。单次通过只能说明该次检查通过，缺少依据时保留待核实。",
}


def write_asset(target, manifest, title):
    target.mkdir(parents=True, exist_ok=False)
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (target / "README.md").write_text(title, encoding="utf-8")


def expert(target, role, name):
    persona = PERSONAS[role]
    manifest = {
        "package_type": "agent_template", "version": "1.0.0", "name": name,
        "description": persona, "persona": {"dir": "persona"},
    }
    if role == "leader":
        manifest["tools"] = [{"file": "report.py", "class": "ReleaseReport"}]
    write_asset(target, manifest, persona)
    (target / "persona").mkdir()
    (target / "persona/persona.md").write_text(persona, encoding="utf-8")
    if role == "leader":
        for filename in ("report.py", "example.json", "README.md"):
            shutil.copy2(ROOT / filename, target / filename)


def build(output, icon):
    name = "yanzhen-release-expert"
    expert(output / name, "leader", name)
    group = "yanzhen-release-team"
    team = output / group
    write_asset(team, {
        "package_type": "agent_group", "version": "1.0.1", "name": group,
        "description": "对照版本发布清单与两轮 JUnit 记录，分工核对需求覆盖、回归和缺陷复测。",
        "instruction": "由 leader 运行 yz_release_report。将同一份结果按角色分发，核对报告摘要，汇总意见与缺失角色，保留人工审批。",
        "agents": list(PERSONAS),
    }, (ROOT / "README.md").read_text(encoding="utf-8"))
    for role in PERSONAS:
        expert(team / "agents" / role, role, role)
    for filename in ("workflow.py", "team.py", "report.py", "example.json"):
        shutil.copy2(ROOT / filename, team / filename)
    for asset in (name, group):
        shutil.copy2(icon, output / asset / "icon.png")
        shutil.make_archive(str(output / asset), "zip", output, asset)


if __name__ == "__main__":
    build(Path(argv[1]), Path(argv[2]))
