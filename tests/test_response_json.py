"""Ambiguous list results cannot authorize subsequent writes."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest

from yanzhen.verifyagent.executor import ToolExecutor
from yanzhen.verifyagent.response_json import (
    AmbiguousResponse,
    http_payload,
    response_json,
)


@pytest.mark.parametrize(
    "payload",
    [
        '{"n":1,"n":2}',
        r'[{"name":"x","\u006eame":"y"}]',
        r'{"id":"\udbad"}',
        '{"foo":{"id":123,"id":123}}',
        "NaN",
        "-Infinity",
        "Infinity",
        "1e5000",
        "-0.00002e-5000",
        "[1e9999]",
        '{"n":' + "8" * 5000 + "}",
    ],
)
def test_invalid_payload(payload):
    with pytest.raises(AmbiguousResponse):
        response_json(payload)
    for m in ("application/json", "text/plain", "application/vnd.api+json"):
        with pytest.raises(AmbiguousResponse):
            http_payload(payload.encode(), m)


@pytest.mark.parametrize("sample", [b"not-json", b'{"result":', b"[] junk", b"\xf0"])
def test_declared_malformed(sample):
    with pytest.raises(AmbiguousResponse):
        http_payload(sample, "APPLICATION/json; charset=utf-8")
    assert http_payload(sample, "text/html")[1] == "text"


def test_real_values():
    assert response_json("[-1,0e-999999,2.01,1e-7,true,null,{},[]]") == [
        -1,
        0,
        2.01,
        1e-7,
        True,
        None,
        {},
        [],
    ]
    assert http_payload(b'{"n": "1"}', "application/json; charset=UTF-8") == (
        {"n": "1"},
        "json",
    )
    assert http_payload(b"", "application/json") == ({"text": ""}, "text")
    assert http_payload(b"12", "")[1] == "other_json"


def test_strict_tool_http_observation():
    async def go():
        replies = iter([b'[{"id":0,"id":2}]', b'{"title":23}', b"[]"])
        calls = []

        async def reply(req):
            calls.append(req.method)
            return httpx.Response(
                200, headers={"Content-Type": "application/json"}, content=next(replies)
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
            t = object.__new__(ToolExecutor)
            t.bindings = True
            t.network_budget = 10
            t.policy = SimpleNamespace(validate=lambda path: path)
            t.clients = {"reader": client}
            address = "http://127.0.0.1:9933/things"
            with pytest.raises(AmbiguousResponse):
                await t.request("reader", "GET", address)
            assert calls == ["GET"]
            assert (await t.request("reader", "GET", address))[
                "representation"
            ] == "json"
            t.bindings = False
            assert (await t.request("reader", "GET", address)) == {
                "status": 200,
                "body": [],
                "url": address,
                "method": "GET",
            }

    asyncio.run(go())


@pytest.mark.parametrize("flag", [None, False, "True", 1])
def test_legacy_observer_keeps_result_shape_and_never_acquires_a_creation_binding(flag):
    async def trial():
        methods = []

        def reply(req):
            methods.append(req.method)
            if req.url.path == "/entry":
                return httpx.Response(302, headers={"Location": "/list"})
            return httpx.Response(200, json={"key": "observed"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
            t = object.__new__(ToolExecutor)
            if flag is not None:
                t.bindings = flag
            t.allow_mutations = True
            t.network_budget = 5
            t.policy = SimpleNamespace(validate=lambda p: p)
            t.clients = {"a": client}
            base = "http://127.0.0.1:9923"
            observed = await t.request("a", "GET", base + "/entry")
            assert observed == {
                "status": 200,
                "url": base + "/list",
                "body": {"key": "observed"},
                "method": "GET",
            }
            with pytest.raises(ValueError, match="创建必须绑定"):
                await t.request(
                    "a",
                    "POST",
                    base + "/list",
                    {"title": "qa-" + "a" * 16},
                    creation="0" * 64,
                )
            assert methods == ["GET", "GET"]

    asyncio.run(trial())
