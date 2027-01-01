"""Install a separate, reproducible workstation and launch the review server."""

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / ".cache" / "experience"
DIGESTS = {
    "darwin_amd64": "69ba51f90105339b3803f57a855d01f8db1480616cd2a35d5630c3063aac1358",
    "darwin_arm64": "be2c309fcc165ff6a8b265ff04b5e96be8b7898c9e3f655542d3a40999479088",
    "linux_amd64": "a5aa13e8cabb452a326dcf281158f716e3b8efcc80edd32e506d8aa119560c51",
    "linux_arm64": "1bc7923c8fea05f3c32cdb3c931dc09303eac82310ebd364ba703f745280ceda",
    "windows_amd64.exe": "756e0cef0728faa766bdb3658398cc2217d54d131f8a9fb1fe1736f1172b9f56",
}


def policy_binary():
    cpu = platform.machine().lower()
    cpu = {"x86_64": "amd64", "aarch64": "arm64"}.get(cpu, cpu)
    key = platform.system().lower() + "_" + cpu + (".exe" if os.name == "nt" else "")
    if key not in DIGESTS:
        raise SystemExit("当前平台缺少已核验的 OPA 发行包")
    binary = CACHE / ("opa_" + key)
    expected = DIGESTS[key]
    if (
        not binary.exists()
        or hashlib.sha256(binary.read_bytes()).hexdigest() != expected
    ):
        url = (
            "https://github.com/open-policy-agent/opa/releases/download/v1.23.2/"
            + binary.name
        )
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            path = Path(tmp) / binary.name
            with urlopen(url, timeout=120) as response, path.open("wb") as f:
                shutil.copyfileobj(response, f)
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise SystemExit("OPA 文件校验失败")
            path.chmod(0o755)
            path.replace(binary)
    return str(binary)


def main():
    os.chdir(ROOT)
    CACHE.mkdir(parents=True, exist_ok=True)
    env = CACHE / "env"
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    os.environ.pop("PYTHONPATH", None)
    os.environ.pop("VIRTUAL_ENV", None)
    os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(CACHE / "browsers")
    if not shutil.which("uv"):
        raise SystemExit("请先安装 uv 并将其加入 PATH")
    if not python.exists():
        subprocess.run(["uv", "venv", "--python", "3.12", str(env)], check=True)
    subprocess.run(
        [
            "uv",
            "pip",
            "sync",
            "--python",
            str(python),
            "examples/handover/dependencies.txt",
        ],
        check=True,
    )
    subprocess.run(
        [str(python), "-m", "playwright", "install", "chromium", "--only-shell"],
        check=True,
    )
    os.environ["YZ_OPA_BIN"] = policy_binary()
    os.execv(str(python), [str(python), "experience.py", *sys.argv[1:]])


if __name__ == "__main__":
    main()
