import asyncio
import json
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import assembly
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def project(root):
    (root / "compose.yaml").write_text(
        "services:\n  db:\n    image: postgres:16\n    environment:\n      PASSWORD: private-material\n  ui:\n    image: example.org/custom\n"
    )
    for d, start in (
        ("api", "node server.js"),
        ("web", "vite"),
        ("examples", "vite"),
        ("build-hooks", "node server.js; false"),
    ):
        p = root / d
        p.mkdir()
        (p / "package.json").write_text(json.dumps({"scripts": {"start": start}}))
        (p / "server.js").write_text("server.listen(process.env.PORT)")
    return assembly.components(root)


def test_composition_roles_and_invalid_choices(tmp_path):
    nodes = project(tmp_path)
    assert [v["role"] for v in nodes] == ["infrastructure", "backend", "frontend"]
    assert "private-material" not in str(nodes)
    sel = {
        "backend": "backend:api",
        "frontend": "frontend:web",
        "infrastructure": ["infrastructure:db"],
        "purpose": "连接服务",
    }
    assert assembly.resolve(nodes, sel) == [nodes[i] for i in (1, 2, 0)]
    for mutation in (
        {"backend": 1},
        {"backend": 0},
        {"frontend": 4},
        {"frontend": 2},
        {"infrastructure": [0]},
        {"infrastructure": [True]},
        {"infrastructure": [1, 1]},
        {"entry": "sh"},
    ):
        with pytest.raises(ValueError):
            assembly.resolve(nodes, {**sel, **mutation})


def test_contract_and_tampering(tmp_path):
    nodes = project(tmp_path)
    leaf = {"request_sent": True, "status": "completed"}

    class Model:
        calls = []
        max_calls = 0

        async def complete(self, task, request, schema):
            leaf["input_digest"] = digest(request)
            self.calls.append(
                {
                    "task": task,
                    "status": "completed",
                    "runtime": {"framework": "openjiuwen"},
                    "underlying_call": leaf,
                    "input_digest": digest(request),
                }
            )
            return schema(
                backend="backend:api",
                frontend="frontend:web",
                infrastructure=["infrastructure:db"],
                purpose="连接服务",
            )

    env = {
        "snapshot": digest(nodes),
        "ready": {"status": 200},
        "services": [{"name": n} for n in ("yz-backend", "yz-frontend", "db")],
    }
    sb = SimpleNamespace(root=tmp_path, info=env)
    choices = asyncio.run(assembly.plan(sb, Model(), {}, nodes, lambda: None))
    rec = env["assembly"]
    rec.update(state="ready", response=env["ready"], parity="unverified")
    p = {
        "project": {"source_sha256": env["snapshot"]},
        "automation": {"environment": env},
    }
    state = {
        "model": {"calls": Model.calls},
        "design_review": [
            {"metadata": leaf, "unvalidated_model_candidate": rec["selection"]}
        ],
    }
    review["verify_assembly"](state, p)
    (tmp_path / "api/package.json").write_text("{}")
    with pytest.raises(ValueError):
        assembly.launch(sb, choices)
    env["services"].pop()
    with pytest.raises(ValueError):
        review["verify_assembly"](state, p)
