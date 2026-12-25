import asyncio
import runpy
from copy import deepcopy

import pytest

from yanzhen.acceptanything import checkpoint, exploration
from yanzhen.acceptanything.discovery import Scope
from yanzhen.verifyagent.schema import digest


def test_resume_exact_reading_only(tmp_path, monkeypatch):
    doc = {"path": "guide.md", "line": 1, "text": "Users can create posts."}
    monkeypatch.setattr(exploration, "blocks", lambda scope: [doc])

    class Model:
        calls = []
        max_calls = 0

        async def complete(self, task, request, schema):
            self.calls.append(
                {
                    "task": task,
                    "runtime": {"framework": "openjiuwen"},
                    "status": "completed",
                    "underlying_call": {
                        "task": task,
                        "status": "completed",
                        "request_sent": True,
                    },
                }
            )
            return schema(claims=[])

    scope = Scope(tmp_path)
    scope.report["obligations"] = []
    model = Model()
    asyncio.run(exploration.interpret(scope, model))
    project = {"source_sha256": "a" * 64, "provenance": {"commit": "b" * 40}}
    plan = {"project": project, "automation": {"discovery": scope.report}}
    leaf = model.calls[0]["underlying_call"]
    record = {"metadata": leaf, "unvalidated_model_candidate": {"claims": []}}
    old = {
        "status": "blocked",
        "sha256": "f" * 64,
        "id": "a" * 32,
        "plan": plan,
        "workflow_state": "COMPLETED",
        "digest": digest(plan),
        "approval": {"approved": True, "digest": digest(plan)},
        "design_review": [record],
        "model": {"calls": model.calls},
    }
    previous = checkpoint.index(old, project)
    with pytest.raises(ValueError):
        checkpoint.index(old, {**project, "source_sha256": "e" * 64})
    new = Scope(tmp_path)
    new.report["obligations"] = []
    asyncio.run(exploration.interpret(new, model, previous=previous))
    assert len(model.calls) == 1
    batch = new.report["reading"][0]
    assert "call" not in batch and batch["checkpoint"]["record"] == record
    review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
    review["verify_reading"]({"request": {"resume_reading": old["id"]}}, new.report)
    corrupted = deepcopy(new.report)
    corrupted["reading"][0]["checkpoint"]["parent"] = "c" * 32
    with pytest.raises(ValueError):
        review["verify_reading"]({"request": {"resume_reading": old["id"]}}, corrupted)
    doc["line"] = 2
    asyncio.run(exploration.interpret(new, model, previous=previous))
    assert len(model.calls) == 2


def test_dense_reading_inventory():
    rows = [
        {"text": "- [ ] Expected visible text\n" * 15, "line": i, "path": "plan.md"}
        for i in range(4)
    ]
    groups = list(exploration.reading_groups(rows))
    assert len(groups) > 1 and [row for g in groups for row in g.values()] == rows
