"""Exact expectations must be grounded independently of response, label and fixture."""

from copy import deepcopy

import pytest

from yanzhen.acceptanything.harness_scope import reassess_status, status_objections


def response(quote, number=421, field="status_code"):
    return dict(
        program="result = handle()\ncopy = result." + field + "\n{'width':copy}",
        checks=[dict(left="width", expected=number, op="eq", line=11)],
        sources=[dict(quote=quote)],
    )


@pytest.mark.parametrize(
    "text",
    [
        "Reject the request before reading the application payload.",
        "Receives a response after a delay of 421 ms.",
        "HTTP response size is 421 bytes.",
        "It never returns HTTP 421.",
        "A response of 421.6 ms is possible.",
        "Instead of returning HTTP 421, it returns HTTP 422.",
        "It returns 4210.",
        "If a request fails, it returns status 422.",
        "状态码不应为 421。",
        "服务收到 421 条记录时返回 200 状态码。",
        "The response time is 421.5 ms.",
    ],
)
def test_unsupported_exact_codes_remain_uncertain(text):
    assert status_objections(response(text))


@pytest.mark.parametrize(
    "text",
    [
        "Returns an HTTP 421 response.",
        "On a routing error, the status code is 421.",
        "An HTTP request returns 421.",
        "Requests without a matching route return HTTP 421.",
        "Uses a 421 status code by default.",
        "状态码为 421。",
        "返回 421 状态码。",
    ],
)
def test_cited_exact_code_is_eligible(text):
    assert not status_objections(response(text))


def test_line_locality_alias_and_input_cannot_supply_basis():
    q = response("The request is refused.")
    q["program"] = (
        "result = handle(421)\n{'width': result.status_code, 'other': other.status_code}"
    )
    q["checks"].append(dict(op="eq", expected=421, line=1, left="other"))
    q["sources"].append(dict(quote="Returns an HTTP 421 response."))
    assert len(status_objections(q)) == 1


@pytest.mark.parametrize("verdict", ["pass", "fail"])
def test_archive_is_not_rewritten_when_old_inference_requires_review(verdict):
    task = dict(
        id="t",
        verdict=verdict,
        attempts=[dict(id="a", spec=response("This request must be rejected."))],
    )
    original = deepcopy(task)
    rows = reassess_status([task])
    assert (
        len(rows) == 1
        and rows[0]["recorded"] == verdict
        and rows[0]["reassessed"] == "review"
    )
    assert task == original


def test_integer_result_and_non_http_status_are_unchanged():
    assert not status_objections(
        response("Convert the value into an integer.", field="value")
    )
    assert not status_objections(
        response("The worker reports its scheduler state.", field="status")
    )
