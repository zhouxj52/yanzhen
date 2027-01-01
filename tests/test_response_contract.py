"""Exercise both the live JSON Schema checker and the isolated portable reader."""

import hashlib
import json
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from yanzhen.acceptanything import observations
from yanzhen.acceptanything import response_contract as rc
from yanzhen.verifyagent.schema import digest

helper = runpy.run_path("tests/test_surface_readback.py")
review = helper["CLI"]


def source(version="3.0.1"):
    old = version == "2.0"
    item = {
        "type": "object",
        "required": ["id", "name"],
        "properties": {
            "name": {"type": "string", "minLength": 2, "maxLength": 80},
            "id": {"type": "integer"},
            "info": {
                "type": "object",
                "required": ["ok"],
                "properties": {"ok": {"type": "boolean"}},
            },
        },
    }
    doc = (
        {
            "swagger": version,
            "produces": ["application/json"],
            "basePath": "/api",
            "definitions": {"Entity": item},
        }
        if old
        else {
            "openapi": version,
            "servers": [{"url": "/api"}],
            "components": {"schemas": {"Entity": item}},
        }
    )
    ref = {"$ref": "#/definitions/Entity" if old else "#/components/schemas/Entity"}

    def entry(code, shape):
        v = {"schema": shape}
        return {"responses": {code: v if old else {"content": {"application/json": v}}}}

    doc["paths"] = {
        "/items": {
            "get": entry("200", {"type": "array", "items": ref}),
            "post": entry("201", ref),
        }
    }
    return doc, item


def prepare(root, doc=None):
    job = helper["project"]("http://127.0.0.1:11112")
    s = job.state
    p = s["plan"]
    f = root / "api.json"
    f.write_text(json.dumps(doc if doc is not None else source()[0]))
    opt = p["automation"]["discovery"]["collections"]["candidates"][0]
    opt.update(
        source=f.name, version=hashlib.sha256(f.read_bytes()).hexdigest(), created=201
    )
    p["responses"] = rc.rc_policy(p, root)
    s["gaps"] = []
    for row in s["actions"]:
        row["observed_value"]["representation"] = "json"
    s["digest"] = digest(p)
    return s, p


def run(s, p, root, want):
    s["response_review"] = v = rc.reconcile(s, p)
    assert v["samples"][0]["state"] == want
    if want in {"difference", "incomplete"}:
        s["gaps"] = [{"source": "responses", "kind": "review", "reason": "r1 待复核"}]
    for src in (None, root):
        review["verify_responses"](s, p, src)
    assert review["scoped_context"](s, p) == observations.scoped(s)
    return v["samples"][0]["events"]


@pytest.mark.parametrize("version", ["2.0", "3.0.4", "3.1.2"])
def test_shapes(tmp_path, version):
    doc, item = source(version)
    if version.startswith("3.1"):
        item["properties"]["name"]["type"] = ["string", "null"]
    s, p = prepare(tmp_path, doc)
    rows = run(s, p, tmp_path, "matched")
    assert len(rows) == 4
    assert all(row["checked"] >= 2 for row in rows)
    assert all(
        row["evidence"] == event["evidence_id"]
        for row, event in zip(rows, s["actions"])
    )
    assert all(row["differences"] == [] for row in rows)
    assert "qa-" not in json.dumps(s["response_review"])
    assert (
        p["responses"]["checks"][0]["rules"]["GET"]["pointer"]
        == "/paths/~1items/get/responses/200"
    )
    assert observations.scoped(s)[0]["scope"] == "sampled_status_fields_only"
    assert s["gaps"] == []


@pytest.mark.parametrize(
    "payload,field,kind",
    [
        ({"name": "ok"}, "/body", "required"),
        ({"name": "ok", "id": False}, "/body/id", "type"),
        ({"name": "短", "id": 21}, "/body/name", "minLength"),
        ({"name": "x" * 90, "id": 2}, "/body/name", "maxLength"),
        ({"name": "ok", "id": 11, "info": {"ok": 0}}, "/body/info/ok", "type"),
        ({"name": "ok", "id": 11, "info": {}}, "/body/info", "required"),
        ({"name": "ok", "id": 1.01}, "/body/id", "type"),
        (None, "/body", "type"),
    ],
)
def test_disagreement_and_location(tmp_path, payload, field, kind):
    s, p = prepare(tmp_path)
    s["actions"][1]["observed_value"]["body"] = payload
    events = run(s, p, tmp_path, "difference")
    assert len(events[1]["differences"]) == 1
    assert events[1]["differences"][0]["path"] == field
    assert events[1]["differences"][0]["keyword"] == kind
    assert "x" * 10 not in repr(events)
    s["gaps"] = []
    with pytest.raises(ValueError):
        review["verify_responses"](s, p, tmp_path)


def test_openapi_nullable_and_required_writeonly(tmp_path):
    doc, shape = source()
    shape["properties"]["name"]["nullable"] = True
    shape["properties"]["privateInput"] = {"type": "string", "writeOnly": True}
    shape["properties"]["apiKey"] = {"type": "string"}
    shape["required"].extend(["privateInput", "apiKey"])
    s, p = prepare(tmp_path, doc)
    s["actions"][1]["observed_value"]["body"] = {"name": None, "id": 2.0}
    run(s, p, tmp_path, "partial")
    assert "privateInput" not in str(p["responses"]) and "apiKey" not in str(
        p["responses"]
    )
    assert p["responses"]["checks"][0]["rules"]["POST"]["omitted"] == 2


@pytest.mark.parametrize(
    "variant,expected",
    [
        ("wrong-media", "incomplete"),
        ("redaction", "partial"),
        ("cut", "partial"),
        ("not-run", "incomplete"),
        ("wrong-code", "difference"),
        ("ref-loop", "partial"),
        ("ambiguous", "partial"),
        ("numeric", "matched"),
        ("partial", "incomplete"),
        ("no-event", "incomplete"),
        ("external", "partial"),
        ("false-array", "difference"),
    ],
)
def test_weak_evidence(tmp_path, variant, expected):
    spec, item = source()
    if variant in ("ref-loop", "external", "ambiguous"):
        item["properties"]["other"] = (
            {
                "$ref": "https://invalid.invalid/never"
                if variant == "external"
                else "#/components/schemas/Entity"
            }
            if variant != "ambiguous"
            else {"oneOf": []}
        )
    s, p = prepare(tmp_path, spec)
    rec = s["actions"][-1]
    obs = deepcopy(rec["observed_value"])
    rec["observed_value"] = obs
    if variant == "not-run":
        rec["ok"] = False
    if variant == "no-event":
        s["actions"].pop()
    if variant == "partial":
        obs["partial_collection"] = True
    if variant == "wrong-media":
        obs["representation"] = "other_json"
    if variant == "wrong-code":
        obs["status"] = 201
    if variant == "numeric":
        obs["body"][0]["id"] = 1.0
    if variant == "redaction":
        obs["body"][0]["name"] = "bound [REDACTED]"
    if variant == "cut":
        obs["body"][0]["name"] = "a" * 16000
    if variant == "false-array":
        obs["body"] = [{"id": None, "name": "ok"}]
    rows = run(s, p, tmp_path, expected)
    if variant == "false-array":
        assert rows[-1]["differences"][0]["path"] == "/body/0/id"


@pytest.mark.parametrize(
    "op",
    [
        "source",
        "shape",
        "remove",
        "evidence",
        "actor",
        "status",
        "digest",
        "chain",
        "deletion",
        "dup",
        "missing",
        "undeclared",
    ],
)
def test_reject_tampering(tmp_path, op):
    s, p = prepare(tmp_path)
    run(s, p, tmp_path, "matched")
    rr = s["response_review"]
    if op == "source":
        (tmp_path / "api.json").write_text("{}")
    if op == "shape":
        p["responses"]["checks"][0]["rules"]["POST"]["shape"]["required"] = []
        s["response_review"] = rc.rc_report(s, p)
    if op == "remove":
        p["responses"]["checks"].clear()
    if op == "evidence":
        s["actions"][1]["evidence_id"] = "replaced"
    if op == "actor":
        s["actions"][1]["action"] = dict(s["actions"][1]["action"], actor="other")
    if op == "status":
        s["actions"][1]["observed_value"]["status"] = 200
    if op == "digest":
        rr["parent"] = "ff"
    if op == "chain":
        rr["chain"] = "00"
    if op == "deletion":
        rr["samples"][0]["events"].pop()
    if op == "dup":
        s["actions"].append(deepcopy(s["actions"][0]))
    if op == "missing":
        del s["response_review"]
    if op == "undeclared":
        del p["responses"]
    with pytest.raises(ValueError):
        review["verify_responses"](s, p, tmp_path)


@pytest.mark.parametrize(
    "issue", ["path", "sha", "missing", "parent", "ver", "utf", "dupe", "unknown"]
)
def test_unsupported_declaration_cannot_pass(tmp_path, issue):
    s, p = prepare(tmp_path)
    opt = p["automation"]["discovery"]["collections"]["candidates"][0]
    path = tmp_path / opt["source"]
    if issue == "sha":
        opt["version"] = "9" * 64
    if issue == "path":
        opt["path"] = "/wrong"
    if issue == "missing":
        path.unlink()
    if issue == "parent":
        opt["source"] = "../api.json"
    if issue == "ver":
        opt["declaration"] = "0" * 64
    if issue == "utf":
        path.write_bytes(b"\x80")
    if issue == "dupe":
        path.write_text('{"openapi":"3.0.0","openapi":"3.0.0"}')
    if issue == "unknown":
        opt["source"] = "api.yaml"
    if issue in ("utf", "dupe"):
        opt["version"] = hashlib.sha256(path.read_bytes()).hexdigest()
    p["responses"] = rc.rc_policy(p, tmp_path)
    assert run(s, p, tmp_path, "unsupported") == []


def test_grammar():
    raw = Path(rc.__file__).read_text()
    assert (
        raw[raw.index("# BEGIN RESPONSE RULES") : raw.index("# END RESPONSE RULES")]
        in Path("skills/yanzhen-acceptance-review/scripts/review_fusion.py").read_text()
    )
    review["verify_responses"]({}, {"version": 1})


def test_runtime_reference_and_mutation(tmp_path):
    spec, item = source()
    spec["components"]["schemas"]["Revision"] = {
        "type": "object",
        "properties": {"number": {"type": "integer"}},
    }
    item["properties"]["info"] = {
        "description": "Revision of the item",
        "allOf": [{"$ref": "#/components/schemas/Revision"}],
    }
    s, p = prepare(tmp_path, spec)
    s["actions"][1]["observed_value"]["body"]["info"] = {"number": True}
    rows = run(s, p, tmp_path, "difference")
    assert all(r["differences"][0]["path"].endswith("info/number") for r in rows[1:])
    malformed = deepcopy(spec)
    malformed["components"]["schemas"]["Revision"] = {
        "allOf": [{"$ref": "#/components/schemas/Revision"}]
    }
    t, q = prepare(tmp_path, malformed)
    run(t, q, tmp_path, "partial")
