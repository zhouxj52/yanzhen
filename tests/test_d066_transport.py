import asyncio

import httpx
import pytest

from yanzhen.verifyagent import openbmb


@pytest.mark.parametrize("allowed,sent", [(False, False), (True, False), (True, True)])
def test_route_retry_requires_opt_in_before_dispatch(monkeypatch, allowed, sent):
    monkeypatch.setenv("HTTPS_PROXY", "http://example.invalid")
    monkeypatch.setenv("YZ_OPENBMB_ALLOW_DIRECT", str(int(allowed)))
    seen = []

    async def request(prompt, record, proxy):
        seen.append(bool(proxy))
        if proxy:
            record["request_sent"] = sent
            raise httpx.ConnectError("test")
        return "ok"

    monkeypatch.setattr(openbmb, "predict", request)
    data = {}
    if allowed and not sent:
        assert asyncio.run(openbmb.generate("", data)) == "ok"
        assert seen == [True, False] and data["health_failure"] == "ConnectError"
    else:
        with pytest.raises(httpx.ConnectError):
            asyncio.run(openbmb.generate("", data))
        assert seen == [True]
    assert "example.invalid" not in str(data)
