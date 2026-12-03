"""Install or import the Chromium bundle required by installed Playwright."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from playwright.sync_api import sync_playwright


def import_cache(source: Path, destination: Path) -> None:
    command = [sys.executable, "-m", "playwright", "install", "--dry-run", "chromium"]
    output = subprocess.check_output(command, encoding="utf-8", timeout=20)
    locations = [Path(line.partition(":")[2].strip()) for line in output.splitlines()
                 if line.lstrip().startswith("Install location:")]
    if not locations or any(path.parent.resolve() != destination for path in locations):
        raise ValueError("无法从已安装的 Playwright 确定浏览器缓存目录")
    missing = [path.name for path in locations if not (source / path.name / "INSTALLATION_COMPLETE").is_file()]
    if missing:
        raise ValueError("浏览器缓存缺少当前 Playwright 要求的组件：" + "、".join(missing))
    if source == destination:
        return
    with tempfile.TemporaryDirectory(dir=destination) as temporary:
        staged = Path(temporary)
        for path in locations:
            shutil.copytree(source / path.name, staged / path.name)
        for path in locations:
            previous = staged / ("previous-" + path.name)
            if path.exists():
                path.rename(previous)
            try:
                (staged / path.name).rename(path)
            except OSError:
                if previous.exists():
                    previous.rename(path)
                raise


def launch_check():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, timeout=20_000)
        version = browser.version
        browser.close()
    return version


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, help="由相同 Playwright 版本安装好的浏览器缓存")
    args = parser.parse_args()
    try:
        if args.cache:
            destination = Path(os.environ["PLAYWRIGHT_BROWSERS_PATH"]).resolve()
            import_cache(args.cache.resolve(strict=True), destination)
        else:
            subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"], check=True,
                           timeout=300)
        print(f"Chromium 已就绪（{launch_check()}）")
        return 0
    except Exception as exc:
        print(f"Chromium 准备失败：{exc}", file=sys.stderr)
        print("下载不可用时，使用 bootstrap.ps1 -BrowserCache 指定同版本缓存。"
              "仅体验 API 和 Flask 源码流程时，可使用 bootstrap.ps1 -ApiOnly。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
