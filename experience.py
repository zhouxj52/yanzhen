"""Start a loopback-only, isolated evaluation workspace."""

import argparse
import asyncio
import json
import os
import secrets
import shutil
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent


async def main(opts):
    import uvicorn

    from examples.handover.station import serve

    base = Path(opts.output).resolve() / uuid.uuid4().hex
    os.environ["YZ_ARTIFACTS_DIR"] = str(base / "records")
    from yanzhen.settings import model_config

    os.environ.update(
        YZ_ENABLE_MODEL="1",
        YZ_OPENJIUWEN_MODEL_PROVIDER="local",
        YZ_LOCAL_URL=opts.url,
        YZ_PORT=str(opts.port),
        YZ_SOURCE_PREWARM="0",
    )
    model_config("local")
    import httpx

    try:
        with httpx.Client(trust_env=False, timeout=6) as api:
            listed = api.get(opts.url.rstrip("/") + "/models")
            listed.raise_for_status()
            names = [m["id"] for m in listed.json()["data"]]
    except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
        raise SystemExit(
            "本地模型目录不可用，请启动兼容服务后重新执行启动命令。未调用其他模型。"
        ) from exc
    model = opts.model or (names[0] if len(names) == 1 else None)
    if not model or model not in names:
        raise SystemExit(
            "模型名称与本地目录不一致，可通过 --model 指定本机服务中的准确名称"
        )
    os.environ["YZ_LOCAL_MODEL"] = model
    opa = os.environ.get("YZ_OPA_BIN") or shutil.which("opa")
    if not opa or "Version: 1.23.2" not in await asyncio.to_thread(
        subprocess.check_output, [opa, "version"], text=True
    ):
        raise SystemExit("需要 OPA 1.23.2，安装方法见部署说明")
    os.environ["YZ_OPA_BIN"] = opa
    base.mkdir(mode=0o700, parents=True)
    profile = json.loads(
        (ROOT / "examples/handover/profile.json").read_text(encoding="utf-8")
    )
    auth = {}
    profile["identities"] = {}
    for role in profile["roles"]:
        env = "YZ_VERIFY_SECRET_" + role.upper()
        token = secrets.token_hex(24)
        os.environ[env] = token
        auth[token] = role
        profile["identities"][role] = {"header_env": {"X-Test-Actor": env}}
    async with serve(base, auth) as origin:
        profile["versions"] = {
            v: f"{origin}/{k}/" for k, v in profile["versions"].items()
        }
        target = base / "profile.json"
        target.write_text(json.dumps(profile, ensure_ascii=False), encoding="utf-8")
        os.environ.update(
            YZ_VERIFY_ALLOWED_ORIGINS=origin, YZ_EXPERIENCE_PROFILE=str(target)
        )
        from playwright.async_api import async_playwright

        from yanzhen.app import create_app
        from yanzhen.verifyagent.source_workflow import load_runtime

        app = create_app()
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            await browser.close()
        print("正在加载 openJiuwen 与浏览器运行环境", flush=True)
        load_runtime()
        print(f"验真工作台 http://127.0.0.1:{opts.port}/experience", flush=True)
        print("本机模型", model, "记录目录", base, flush=True)
        await uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=opts.port, access_log=False)
        ).serve()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument(
        "--url", default=os.getenv("YZ_LOCAL_URL", "http://127.0.0.1:8080/v1")
    )
    p.add_argument("--model", default=os.getenv("YZ_LOCAL_MODEL"))
    p.add_argument("--port", type=int, default=8768)
    p.add_argument("--output", default=ROOT / ".artifacts/experience")
    asyncio.run(main(p.parse_args()))
