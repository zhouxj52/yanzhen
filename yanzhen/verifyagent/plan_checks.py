"""Reject ungrounded plans before a reviewer can freeze them."""

from .security import TargetPolicy


def validate_plan(bundle, target):
    policy = TargetPolicy(target)
    errors = []
    base = target.base_url.rstrip("/") + "/"
    elements = bundle.discovery.get("observation", {}).get("elements", [])
    for c in bundle.contracts:
        operations = c.constraints.required_operations
        kinds = set(c.constraints.required_actions) | {op.kind for op in operations}
        probes = {p.id: p for p in c.probes}
        for p in [*c.probes, *operations]:
            if p.url:
                try:
                    absolute = policy.validate(p.url)
                    if (
                        absolute.startswith(base)
                        and policy.validate(absolute[len(base) :] or "./") == absolute
                    ):
                        p.url = absolute[len(base) :] or "./"
                except ValueError:
                    errors.append(f"{c.id} 请求超出授权范围")
        for p in probes.values():
            if p.phase == "checkpoint" and p.after_action not in kinds:
                errors.append(f"{p.id} 的检查点缺少必需操作 {p.after_action}")
            loc = p.locator
            if (
                elements
                and loc
                and "navigate" not in kinds
                and p.phase in ("before", "always")
            ):
                if loc.by in ("testid", "label", "placeholder") and not any(
                    e.get(loc.by) == loc.value for e in elements
                ):
                    errors.append(
                        f"{p.id} 初始控件不存在，请使用 observation.elements 中的定位信息"
                    )
        for check in c.invariants + c.preconditions:
            if (
                check.expected is not None
                and any(
                    op.kind == "fill" and op.value == check.expected
                    for op in operations
                )
                and probes[check.left].source_type == "dom_text"
            ):
                errors.append(
                    f"{check.id} 不能在填写前断言已填入本次测试值，请改为操作后检查"
                )
    return errors
