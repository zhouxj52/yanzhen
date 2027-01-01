from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = Path(os.getenv("YZ_ARTIFACTS_DIR", str(ROOT / ".artifacts"))).resolve()


def initialize() -> None:
    for folder in (ARTIFACTS, ROOT / ".tmp", ROOT / ".cache" / "browsers"):
        folder.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / ".cache" / "browsers"))
    os.environ.setdefault("TEMP", str(ROOT / ".tmp"))
    os.environ.setdefault("TMP", str(ROOT / ".tmp"))
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip().startswith("YZ_"):
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def model_config(provider: str = "qwen") -> dict:
    if provider == "local":
        from urllib.parse import urlsplit
        url = os.getenv("YZ_LOCAL_URL", "http://127.0.0.1:8080/v1").rstrip("/")
        parsed = urlsplit(url)
        if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
                or parsed.username is not None or parsed.password is not None
                or parsed.path != "/v1" or parsed.query or parsed.fragment or not parsed.port
                or url != f"http://{parsed.netloc}/v1"):
            raise ValueError("本地模型仅允许回环地址、端口及 /v1 路径")
        name = os.getenv("YZ_LOCAL_MODEL", "").strip()
        return dict(enabled=os.getenv("YZ_ENABLE_MODEL") == "1" and
                    os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == "local",
                    base_url=url, model=name, key="", allow_no_key=bool(name))
    if provider == "codex_sol":
        from shutil import which
        from .verifyagent.codex_sol import MODEL
        return dict(enabled=os.getenv("YZ_ENABLE_MODEL") == "1" and os.getenv("YZ_OPENJIUWEN_MODEL_PROVIDER") == provider,
                    base_url="stdio://codex", model=MODEL, key="", allow_no_key=bool(which("codex")))
    if provider == "openbmb_free":
        from .verifyagent.openbmb import ENDPOINT, MODEL
        return dict(enabled=os.getenv("YZ_ENABLE_MODEL", "0")=="1", base_url=ENDPOINT,
                    model=MODEL,key="",allow_no_key=True)
    if provider == "opencode_free":
        return {
            "enabled": os.getenv("YZ_ENABLE_MODEL", "0") == "1",
            "base_url": "https://opencode.ai/inference/openai/v1",
            "model": "deepseek-v4.1-flash-free",
            "key": os.getenv("YZ_OPENCODE_API_KEY", ""),
            "allow_no_key": True,
        }
    if provider == "deepseek":
        return {
            "enabled": os.getenv("YZ_ENABLE_MODEL", "0") == "1",
            "base_url": os.getenv("YZ_DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/"),
            "model": os.getenv("YZ_DEEPSEEK_MODEL", "deepseek-flash"),
            "key": os.getenv("YZ_DEEPSEEK_API_KEY", "") or os.getenv("DEEPSEEK_API_KEY", ""),
            "allow_no_key": False,
        }
    if provider != "qwen":
        raise ValueError("不支持的模型提供方")
    return {
        "enabled": os.getenv("YZ_ENABLE_MODEL", "0") == "1",
        "base_url": os.getenv("YZ_LLM_BASE_URL", "https://dashscope.aliyuncs.com/compatible-mode/v1").rstrip("/"),
        "model": os.getenv("YZ_LLM_MODEL", "Qwen3-Coder-30B-A3B-Instruct"),
        "key": os.getenv("YZ_LLM_API_KEY", ""),
        "allow_no_key": os.getenv("YZ_LLM_ALLOW_NO_KEY", "0") == "1",
    }
