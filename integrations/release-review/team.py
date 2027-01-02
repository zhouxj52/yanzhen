"""Run a release review using openJiuwen SwarmFlow and a host-provided backend."""
import json
from hashlib import sha256
from pathlib import Path

from openjiuwen.agent_teams.workflow.engine.runner import run_workflow
from openjiuwen.harness.resources import load_agent_template_package

ROLES = {
    "coverage": ("requirements", "unmapped_cases"),
    "regression": ("baseline", "candidate", "changes"),
    "defects": ("defects",),
}


async def assess(report, backend):
    """The caller supplies the trusted report and explicitly authorizes model access."""
    root = Path(__file__).resolve().parent
    members = root / "agents"
    evidence = json.dumps(report, ensure_ascii=False, sort_keys=True)
    digest = sha256(evidence.encode()).hexdigest()
    report = json.loads(evidence)
    tasks = {}
    for role, keys in ROLES.items():
        spec = load_agent_template_package(members / role / "manifest.json")
        tasks[role] = {
            "instructions": spec.prompt_sections[0].content["cn"],
            "evidence": {key: report[key] for key in keys},
        }
    result = await run_workflow(
        str(root / "workflow.py"),
        args={"tasks": tasks, "digest": digest},
        backend=backend,
    )
    return {"report": report, "review": result}
