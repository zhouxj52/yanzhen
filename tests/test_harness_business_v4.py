"""Regression controls around the independent interpretation and repair protocol."""

import ast
import copy
import pytest
from yanzhen.acceptanything import harness_proof as proof, harness_journeys as journeys
import test_harness_get_shape as guest

synthetic = guest.synthetic


def packet(quote="The reader returns the output after processing."):
    return dict(id="frozen", packages=["sample"], sources=[dict(quote=quote)])


def plan(code, op="eq", expected="private_value"):
    return dict(
        title="读取输出",
        why="公开接口规定返回处理结果",
        program=code,
        checks=[dict(left="value", op=op, expected=expected, line=1)],
    )


def test_real_host_observation_against_dynamic_attribute(synthetic, tmp_path):
    p = packet()
    obs, _, raw = synthetic("result.get('output')")
    old = proof.bind(plan(raw), p, version=4)
    assert proof.assess(old, obs, p)["verdict"] == "blocked"
    target = "result.result['output']"
    revised = plan(raw.replace("result.get('output')", target))
    new = proof.bind(revised, p, old, observation=obs, version=4)
    assert new["checks"] == old["checks"] and new["protocol"] == 4
    (tmp_path / "guest").rename(tmp_path / "first-run")
    successful, _, _ = synthetic(target)
    assert proof.assess(new, successful, p)["verdict"] == "pass"
    # A successful rerun does not remove the original failure.
    assert obs["error"] == "AttributeError"
    for k, v in (
        ("missing_get", "other"),
        ("root", "other"),
        ("output", "other"),
        ("line", 9),
        ("column", 3),
    ):
        changed = copy.deepcopy(obs)
        changed["usage_shape"][k] = v
        with pytest.raises(ValueError):
            proof.bind(revised, p, old, observation=changed, version=4)
    for code in (
        revised["program"].replace("read()", "read(0)"),
        revised["program"].replace("'output'", "'other'"),
        revised["program"].replace("await ", ""),
        revised["program"].replace("result.result", "result"),
    ):
        with pytest.raises(ValueError):
            proof.bind(plan(code), p, old, observation=obs, version=4)
    with pytest.raises(ValueError):
        proof.bind(revised, p, old, observation=dict(obs, value=None), version=4)


def test_versioned_normalization_does_not_discard_calls():
    code = "import sample\nr=sample.read()\nv={'value':r.output}\nprint(v)"
    with pytest.raises(ValueError):
        proof.bind(plan(code), packet(), version=3)
    normalized = proof.bind(plan(code), packet(), version=4)
    assert normalized["protocol"] == 4
    assert [
        ast.unparse(n)
        for n in ast.walk(ast.parse(normalized["program"]))
        if isinstance(n, ast.Call)
    ] == ["sample.read()"]


def test_field_is_not_a_write_contract():
    p = packet("- **title**(str, optional): Work title. Default: ``.")
    x = plan(
        "import sample\ns=sample.Session()\ns.put('ab')\na=s.fetch()\n{'value':a.title}",
        expected="ab",
    )
    assert "protocol" not in proof.bind(x, p, version=3)
    with pytest.raises(ValueError, match="字段"):
        proof.bind(x, p, version=4)
    assert proof.bind(x, packet("A read returns the last written title."), version=4)


def test_keys_are_independent_of_values(synthetic):
    obs, _, raw = synthetic("result.result")
    assert obs["value"]["value"]["output"] == "private_value"
    p = packet()

    def vote(op, ver, expected):
        request = plan(raw, op, expected)
        return proof.assess(proof.bind(request, p, version=ver), obs, p)

    assert vote("contains", 3, "private_value")["verdict"] == "fail"
    assert vote("contains", 4, "private_value")["verdict"] == "blocked"
    assert vote("has_key", 4, "output")["verdict"] == "pass"
    assert vote("has_key", 4, "private_value")["verdict"] == "fail"
    assert vote("contains", 4, {"output": "private_value"})["verdict"] == "pass"
    assert vote("contains", 4, {"output": "bad"})["verdict"] == "fail"
    with pytest.raises(ValueError, match="旧协议"):
        vote("has_key", 3, "output")


def test_evidence_messages_remain_separate():
    params = dict(
        usage=[],
        packages=["sample"],
        sources=[],
        id="new",
        topic="topic",
        focus="",
        access=["sample.continue_job → out.message"],
    )
    body = journeys.payload(params, journeys.work(params))
    assert body["access_for_usage_only"] == params["access"] and not body["sources"]


def test_local_verifier_requires_independent_failed_check_alignment():
    quote = "The saved entry returns the written title."
    check = dict(line=1, left="title", op="eq", expected="blue")
    attempt = dict(
        spec=dict(protocol=4, checks=[check], sources=[dict(quote=quote)]),
        verdict="fail",
        evaluation=dict(rows=[dict(rule=check, verdict="fail")]),
    )
    review = dict(
        action="accept",
        reason="期望 blue，读回 red",
        support=[
            dict(line=1, left="title", quote=quote, why="取回的标题应为保存时的标题")
        ],
    )
    assert proof.final(attempt, review, version=4) == "review"
    for differences in ([True], [0], [1, 1], "1", [1.0], [2], None):
        assert (
            proof.final(attempt, dict(review, differences=differences), version=4)
            == "review"
        )
    assert proof.final(attempt, dict(review, differences=[1]), version=4) == "fail"
    assert (
        proof.final(
            dict(attempt, verdict="pass"), dict(review, differences=[1]), version=4
        )
        == "review"
    )


def test_typename_claim_requires_an_exact_declared_name():
    req = plan(
        "import sample\nrow=sample.read()\n{'value':type(row).__name__}",
        expected="Report",
    )
    for q in ("This returns a ReportV2.", "It returns a saved item."):
        with pytest.raises(ValueError, match="公开类型"):
            proof.bind(req, packet(q), version=4)
    assert proof.bind(req, packet("Returns a Report or None when empty."), version=4)
    with pytest.raises(ValueError):
        proof.bind(req, packet("Returns a Report."), version=3)
