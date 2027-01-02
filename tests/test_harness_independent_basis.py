"""A voted difference must be supported independently of the observed result."""

import pytest
from yanzhen.acceptanything import harness_proof as proof, harness_support as support


QUOTE = "Reading a stored item returns the body field."
PAGE = {"id": "p", "packages": ["sample"], "sources": [{"quote": QUOTE}]}
CODE = "import sample\nr = sample.read('demo')\n{'data':r.data,'flag':r.flag}"
GOOD = {"line": 1, "op": "has_key", "left": "data", "expected": "body"}
EXTRA = {"line": 1, "op": "eq", "left": "flag", "expected": "done"}
PLAN = dict(title="读取保存结果", why="应包含正文", program=CODE, checks=[GOOD, EXTRA])


@pytest.mark.parametrize(
    "extra", [EXTRA, dict(EXTRA, op="lacks_key"), dict(EXTRA, expected="完成")]
)
def test_undeclared_label_must_be_replanned_before_execution(extra):
    with pytest.raises(ValueError, match="第 2 项"):
        proof.bind(dict(PLAN, checks=[GOOD, extra]), PAGE, version=5)
    assert proof.bind(PLAN, PAGE, version=4)["checks"] == [GOOD, EXTRA]
    reduced = dict(PLAN, checks=[GOOD], program=CODE.replace(",'flag':r.flag", ""))
    assert proof.bind(reduced, PAGE, version=5)["protocol"] == 5


@pytest.mark.parametrize(
    "source",
    [
        "import sample\nx='done'\nr=sample.read('demo')\n{'done':r.flag}",
        "import sample\nx='done'\nx='unrelated'\nr=sample.read(x)\n{'done':r.flag}",
        "import sample\nr=sample.read('demo')\n{'flag':r.get('done')}",
        "import sample\nr=sample.read('demo') # done\n{'flag':r.flag}",
        "import sample\nr=sample.read({'done':'x'})\n{'flag':r.flag}",
    ],
)
def test_literal_must_not_come_from_comment_unused_variable_or_output(source):
    assert support.unsupported_constant(EXTRA, "Returns undone or done_later.", source)


@pytest.mark.parametrize(
    "code",
    [
        "save('done')",
        "name='done'\nsave(name)",
        "name='done'\nsave({'row':[name]})",
        "save(title='done')",
    ],
)
def test_literal_may_be_a_stimulus(code):
    assert not support.unsupported_constant(EXTRA, QUOTE, code)


@pytest.mark.parametrize(
    "why",
    [
        "原文未规定返回值",
        "说明无法推出该结果",
        "文档没有明确依据",
        "据此不能证明变化",
        "没有提供足够的证据，依据不足。",
        "文档缺乏明确的依据",
        "该推导不成立",
        "No supporting evidence. Cannot justify the expected value.",
        "The state is not explicitly specified.",
        "The value lacks evidence.",
    ],
)
@pytest.mark.parametrize("where", ["reason", "why"])
@pytest.mark.parametrize("result", ["pass", "fail"])
def test_conflicting_accept_cannot_count_as_pass_or_fail(why, where, result):
    attempt = dict(
        spec=dict(protocol=5, checks=[GOOD], sources=PAGE["sources"]),
        verdict=result,
        evaluation={"rows": [{"verdict": result}]},
    )
    ok = "读取保存结果时返回正文"
    review = dict(
        action="accept",
        reason=(why if where == "reason" else ok),
        support=[
            dict(line=1, left="data", quote=QUOTE, why=(why if where == "why" else ok))
        ],
        differences=[1] if result == "fail" else [],
    )
    assert proof.final(attempt, review, version=5) == "review"
    assert proof.withdrawn_basis(attempt, review)
    attempt["spec"]["protocol"] = 4
    assert proof.final(attempt, review, version=4) == result


@pytest.mark.parametrize(
    "reason",
    [
        "未发现缺少字段的问题",
        "结果未包含预期字段",
        "The result does not contain the promised field.",
        "原文规定无法解析时返回空值。",
    ],
)
def test_expected_negative_outcomes_are_not_disclaimers(reason):
    assert not support.disclaimed(reason)
