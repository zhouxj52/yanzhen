"""Anonymous public demo transport. Never use a personal Hugging Face credential."""

import asyncio
import hashlib
import json
import os
import re

import httpx

from . import dispatch, http_admission

ENDPOINT = "https://openbmb-minicpm5-15b-a2-5b-demo.hf.space"
MODEL = "MiniCPM5-15B-A2.5B"


def extract(event, data):
    if event != "complete":
        raise ValueError("公开模型未返回完整结果")
    values = json.loads(data)
    if (
        not isinstance(values, list)
        or len(values) != 1
        or not isinstance(values[0], str)
    ):
        raise ValueError("模型响应结构异常")
    value = values[0].strip()
    if value.startswith("Error:"):
        raise ValueError("模型上游报告执行失败")
    if value.startswith("```") and value.endswith("```"):
        value = value.split("\n", 1)[-1][:-3].strip()
    return value


async def connect(client, method, url, **options):
    # Only a TLS/TCP connection failure is safe to retry, never a read timeout
    # or a server error after an inference may have been queued.
    for index in range(3):
        try:
            return await client.request(method, url, **options)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if index == 2:
                raise
            await asyncio.sleep(0.4 * 2**index)


async def generate(prompt, entry):
    # Route changes are opt-in and end at the health check. A queued
    # prediction must never be sent again after losing a response.
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
    routes = [proxy]
    if proxy and os.environ.get("YZ_OPENBMB_ALLOW_DIRECT") == "1":
        routes.append(None)
    async with asyncio.timeout(190):
        for index, route in enumerate(routes):
            entry["transport"] = "proxy" if route else "direct"
            try:
                return await predict(prompt, entry, route)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError) as exc:
                if entry.get("request_sent") or index == len(routes) - 1:
                    raise
                entry["health_failure"] = type(exc).__name__


async def predict(prompt, entry, proxy):
    transport = httpx.AsyncHTTPTransport(proxy=proxy, retries=1)
    async with httpx.AsyncClient(
        transport=transport, timeout=90, trust_env=False
    ) as client:
        try:
            raw = await connect(client, "GET", ENDPOINT + "/health", timeout=10)
            http_admission.observe(entry, raw)
            health = raw.raise_for_status().json()
            if (
                not isinstance(health, dict)
                or health.get("model") != MODEL
                or health.get("status") != "ok"
            ):
                raise ValueError("OpenBMB 公开端点未确认运行模型")
        except (ValueError, httpx.HTTPError) as exc:
            entry.update(outcome="not_sent", health_failure=type(exc).__name__)
            raise
        entry.pop("outcome", None)
        entry.update(
            requested_model=MODEL,
            model=MODEL,
            identity_source="space /health",
            prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(),
        )
        dispatch.http_mark(entry, "sending")
        entry["request_sent"] = True
        r = await connect(
            client,
            "POST",
            ENDPOINT + "/gradio_api/call/predict",
            json={"data": [prompt, [], False, 0.1, 0.95]},
        )
        entry["http_status"] = r.status_code
        http_admission.observe(entry, r)
        r.raise_for_status()
        if r.status_code != 200:
            raise ValueError("公开模型未确认提交状态")
        identifier = r.json()["event_id"]
        if not re.fullmatch("[a-f0-9]{32}", identifier):
            raise ValueError("无法校验公开模型事件编号")
        entry["request_id"] = identifier
        dispatch.http_mark(entry, "accepted")
        async with client.stream(
            "GET", ENDPOINT + "/gradio_api/call/predict/" + identifier
        ) as stream:
            stream.raise_for_status()
            if stream.status_code != 200:
                raise ValueError("公开模型事件流未就绪")
            event = ""
            async for line in stream.aiter_lines():
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:") and event in ("complete", "error"):
                    # Save the distinct server terminal even if its body is unusable.
                    entry["response_event"] = event
                    value = extract(event, line[5:].strip())
                    entry["response_sha256"] = hashlib.sha256(value.encode()).hexdigest()
                    return value
        raise ValueError("模型响应中断，未确认终态")
