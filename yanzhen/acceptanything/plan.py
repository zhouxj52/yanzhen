"""Ask for an executable plan once, then execute only the reviewed values."""

from pydantic import Field
from ..verifyagent.schema import Action, Strict, GenericContract
from ..verifyagent.oracle import operation_gaps


class Scenario(Strict):
    contract: GenericContract
    counterexample: str = Field(
        min_length=1, max_length=512, description="一句话说明只检查表面成功会漏掉什么"
    )
    actions: list[Action] = Field(
        max_length=60, description="按顺序执行的业务步骤，最终观测由 probes 自动执行"
    )


class DeliveryDesign(Strict):
    scenarios: list[Scenario]
    clarification_questions: list[str] = Field(default_factory=list)

    def parts(self):
        return dict(
            contracts=[x.contract for x in self.scenarios],
            clarification_questions=self.clarification_questions,
        )

    def check(self, target, observation):
        from ..verifyagent.security import TargetPolicy

        policy = TargetPolicy(target)
        errors = []
        for s in self.scenarios:
            ids, rows = set(), []
            c = s.contract
            if len(s.actions) >= c.constraints.max_steps:
                errors.append(c.id + " 需为结束判定保留一步")
            elements = observation.get("elements", [])
            for a in s.actions:
                if (
                    a.id in ids
                    or not set(a.depends_on) <= ids
                    or a.actor not in {"anonymous", *target.identities}
                ):
                    errors.append(a.id + " 标识、依赖或身份错误")
                if a.kind in c.constraints.forbidden_actions:
                    errors.append(a.id + " 违反禁止动作")
                if a.url:
                    try:
                        from urllib.parse import urlsplit

                        policy.validate(a.url)
                        if urlsplit(a.url).scheme or a.url.startswith("/"):
                            errors.append(a.id + " 请改用目标路径内的相对地址")
                    except ValueError:
                        errors.append(a.id + " 超出授权地址")
                if a.locator and a.kind in ("fill", "select", "click") and elements:
                    loc = a.locator
                    found = any(
                        e.get("locator")
                        and e["locator"]["by"] == loc.by
                        and e["locator"]["value"] == loc.value
                        and (loc.by != "role" or e["locator"].get("role") == loc.role)
                        for e in elements
                    )
                    if not found:
                        errors.append(a.id + " 请使用浏览器发现的原始 locator")
                ids.add(a.id)
                rows.append(dict(action=a.model_dump(mode="json"), ok=True))
            if operation_gaps(c, rows, target):
                errors.append(c.id + " 操作与冻结条件不一致")
            for p in c.probes:
                if (
                    p.phase == "checkpoint"
                    and len(
                        [
                            a
                            for a in s.actions
                            if a.kind == p.after_action
                            and (not p.after_action_id or a.id == p.after_action_id)
                        ]
                    )
                    != 1
                ):
                    errors.append(p.id + " 检查点必须对应唯一操作")
        return errors
