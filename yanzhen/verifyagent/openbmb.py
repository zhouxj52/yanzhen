"""Anonymous public demo transport. Never use a personal Hugging Face credential."""

import asyncio
import hashlib
import json
import os
import re

import httpx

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
    # Only connection establishment may be retried. Never resubmit an accepted prediction.
    transport = httpx.AsyncHTTPTransport(proxy=os.environ.get("HTTPS_PROXY"), retries=5)
    async with (
        asyncio.timeout(190),
        httpx.AsyncClient(transport=transport, timeout=90, trust_env=False) as client,
    ):
        health = (
            (await connect(client, "GET", ENDPOINT + "/health"))
            .raise_for_status()
            .json()
        )
        if health.get("model") != MODEL or health.get("status") != "ok":
            raise ValueError("OpenBMB 公开端点未确认运行模型")
        entry.update(
            request_sent=True,
            requested_model=MODEL,
            model=MODEL,
            identity_source="space /health",
            prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(),
        )
        r = await connect(
            client,
            "POST",
            ENDPOINT + "/gradio_api/call/predict",
            json={"data": [prompt, [], False, 0.1, 0.95]},
        )
        entry["http_status"] = r.status_code
        r.raise_for_status()
        identifier = r.json()["event_id"]
        if not re.fullmatch("[a-f0-9]{32}", identifier):
            raise ValueError("无法校验公开模型事件编号")
        entry["request_id"] = identifier
        async with client.stream(
            "GET", ENDPOINT + "/gradio_api/call/predict/" + identifier
        ) as stream:
            stream.raise_for_status()
            event = ""
            async for line in stream.aiter_lines():
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:") and event in ("complete", "error"):
                    value = extract(event, line[5:].strip())
                    entry.update(
                        response_sha256=hashlib.sha256(value.encode()).hexdigest(),
                        response_event=event,
                    )
                    return value
        raise ValueError("模型响应中断，未确认终态")
