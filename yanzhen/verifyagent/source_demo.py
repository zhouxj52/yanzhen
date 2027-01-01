"""Synthetic Flask project for the guided delivery acceptance demonstration."""

from .projects import save_project
from .source_flow import Contract, PlanInput, read_plan, verified_report


SCENARIO = "delivery-status"
CONTRACT = Contract(
    requirement="交付完成后，GET /delivery-status 必须返回 HTTP 200，正文为 ready。",
    path="/delivery-status",
    status=200,
    body="ready",
)


def demo_request(parent: str | None) -> PlanInput:
    if parent:
        original = read_plan(parent)["plan"]
        if (original.get("demo_variant") != "broken"
                or original["contract"] != CONTRACT.model_dump()
                or verified_report(parent).get("business") != "fail"):
            raise ValueError("请先完成内置缺陷版验收，再复验修复版。")

    variant = "repaired" if parent else "broken"
    body = "ready" if parent else "stale"
    files = {
        "app.py": (
            "from flask import Flask\n\napp = Flask(__name__)\n\n\n"
            '@app.get("/delivery-status")\ndef delivery_status():\n'
            f'    return "{body}"\n'
        ).encode(),
        "test_app.py": (
            "from app import app\n\n\n"
            "def test_delivery_status_is_reachable():\n"
            '    assert app.test_client().get("/delivery-status").status_code == 200\n'
        ).encode(),
        "README.md": (
            "# 验真内置交付状态示例\n\n"
            "自测确认接口可访问。业务契约还要求正文为 ready。\n"
        ).encode(),
    }
    project = save_project(files, "builtin_demo", {"scenario": SCENARIO, "variant": variant})
    return PlanInput(project=project["id"], entry="app:app", contract=CONTRACT,
                     challenge=True, parent=parent)
