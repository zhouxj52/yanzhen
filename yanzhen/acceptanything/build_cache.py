"""Prepare public build assets without granting a target process network access.

Read literal framework declarations as data. A building process can read only
its private snapshot of an exact-URL cache. Nothing requested dynamically is
forwarded. No preloads in native tests or the running application.
"""
from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile
import time

import esprima
import httpx

from ..settings import ROOT
from .formats import require

TOOLS = ROOT / "scripts/fusion-runner/build-cache"
CACHE = ROOT / ".cache/runner-packages/web"
DIRECTORY = "https://fonts.google.com/metadata/fonts"
CSS = "https://fonts.googleapis.com/css2?"
FONT = re.compile(r"https://fonts\.gstatic\.com/s/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+\.woff2")
AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
         "(KHTML, like Gecko) Chrome/80.0.3987.132 Safari/537.36")
FAILURES = (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError,
            OSError, tarfile.TarError, httpx.HTTPError, esprima.Error)


def properties(node):
    require(node["type"] == "ObjectExpression", "动态配置")
    result = {}
    for prop in node["properties"]:
        require(prop["type"] == "Property" and not prop["computed"] and prop["kind"] == "init",
                "动态模块键")
        name = prop["key"].get("name", prop["key"].get("value"))
        require(isinstance(name, str) and name not in result, "模块键有歧义")
        result[name] = prop["value"]
    return result


def literal(node):
    require(node["type"] == "Literal", "配置项不是常量")
    return node["value"]


def nuxt_config(folder):
    path = folder / "nuxt.config.js"
    if not path.is_file() or path.is_symlink():
        return
    try:
        raw = path.read_bytes()
        ast = esprima.parseModule(raw.decode("utf-8-sig")).toDict()
        (config,) = [x["declaration"] for x in ast["body"] if x["type"] == "ExportDefaultDeclaration"]
        return properties(config), hashlib.sha256(raw).hexdigest()
    except FAILURES:
        return


def google_fonts(config):
    modules = []
    for group in ("modules", "buildModules"):
        for module in config.get(group, {}).get("elements", []):
            if module.get("type") == "ArrayExpression":
                args = module["elements"]
                if len(args) == 2 and args[0].get("value") == "@nuxtjs/google-fonts":
                    modules.append(properties(args[1]))
            elif module.get("value") == "@nuxtjs/google-fonts":
                modules.append(properties(config["googleFonts"]))
    if not modules:
        return
    (options,) = modules
    require(literal(options["download"]) is True, "未声明下载字体")
    display = literal(options["display"]) if "display" in options else None
    require(display in {None, "swap", "auto", "block", "fallback", "optional"}, "字体显示策略无效")
    families = {}
    for family, weights in properties(options["families"]).items():
        require(re.fullmatch("[A-Za-z0-9]+(?: [A-Za-z0-9]+)*", family), "字体名不可用")
        if weights.get("value") is True:
            families[family] = []
        else:
            values = [literal(weight) for weight in weights["elements"]]
            require(values and all(type(n) is int and n in range(100,1000,100) for n in values)
                    and values == sorted(set(values)), "不支持的字体变体")
            families[family] = values
    require(families, "没有字体")
    return families, display


def style_url(request, catalog):
    families, display = request
    public = {r["family"] for r in json.loads(catalog)["familyMetadataList"]
              if r.get("isOpenSource") is True}
    require(set(families) <= public, "未在公开目录核对字体")
    params = []
    for name, weights in families.items():
        value = name.replace(" ", "+")
        if weights:
            value += ":wght@" + ";".join(map(str, weights))
        params.append("family=" + value)
    if display:
        params.append("display=" + display)
    return CSS + "&".join(params)


def font_urls(body):
    text = body.decode("utf-8")
    require("@font-face" in text and not re.search(r"(?i)@import|\\|[<>]", text), "非字体样式表")
    urls = sorted(set(re.findall(r"url\(([^)]*)\)", text)))
    require(urls and all(FONT.fullmatch(url) for url in urls), "外部字体不在允许范围")
    return urls


def download(client, url, mime, *, integrity=None):
    # Content-addressed blobs, atomic receipts. Never trust a local symlink or
    # a cache manifest's URL as the destination of a new network request.
    key = hashlib.sha256(url.encode()).hexdigest()
    index = CACHE / (key + ".json")
    def valid(raw):
        return bool(raw) and (not integrity or
                "sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode() == integrity)
    if index.is_file() and not index.is_symlink():
        try:
            row = json.loads(index.read_bytes())
            if row["url"] == url and row["media"] == mime and re.fullmatch("[a-f0-9]{64}",row["sha256"]):
                blob = CACHE / row["sha256"]
                if blob.is_file() and not blob.is_symlink():
                    raw = blob.read_bytes()
                    if (valid(raw) and len(raw) == row["bytes"] and
                            hashlib.sha256(raw).hexdigest() == row["sha256"]):
                        return row, raw
        except FAILURES:
            pass
    for attempt in range(4):
        try:
            r = client.get(url, headers={"user-agent":AGENT})
            r.raise_for_status()
            raw = r.content
            actual = r.headers.get("Content-Type","").partition(";")[0].lower().strip()
            require(valid(raw) and (actual == mime or integrity), "构建资源类型或校验值不匹配")
            break
        except httpx.HTTPError:
            if attempt == 3:
                raise
            time.sleep(0.5 * 2**attempt)
    row = dict(url=url, media=mime, bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    for path, data in ((CACHE/row["sha256"], raw),(index, json.dumps(row).encode())):
        with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as f:
            f.write(data)
        os.replace(f.name, path)
    return row, raw


def install_tools(client, dest, pool):
    """Only packages from the platform's own pinned lock, no npm CLI or lifecycle hooks."""
    lock = (TOOLS / "package-lock.json").read_bytes()
    worker = (TOOLS / "offline.cjs").read_bytes()
    def install(item):
        path, package = item
        require(re.fullmatch(r"node_modules/(?:@[a-z0-9-]+/)?[a-z0-9-]+", path)
                and re.fullmatch(r"https://registry\.npmjs\.org/(?:@[a-z0-9-]+/)?[a-z0-9-]+/-/[a-z0-9.-]+\.tgz",
                                 package["resolved"])
                and package["integrity"].startswith("sha512-"), "非平台锁定依赖")
        _, raw = download(client, package["resolved"], "application/octet-stream",
                          integrity=package["integrity"])
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tar:
            for member in tar:
                parts=PurePosixPath(member.name).parts
                if member.isdir():
                    continue
                require(member.isfile() and not member.issparse() and len(parts)>1
                        and parts[0] == (path.rsplit("/",1)[1] if path.startswith("node_modules/@types/") else "package") and ".." not in parts and "\\" not in member.name,
                        "非法依赖归档路径")
                target=dest.joinpath(path,*parts[1:])
                target.parent.mkdir(exist_ok=True,parents=True)
                with target.open("xb") as f:
                    f.write(tar.extractfile(member).read())
    packages=json.loads(lock)["packages"]
    list(pool.map(install, [(k,v) for k,v in packages.items() if k]))
    (dest/"offline.cjs").write_bytes(worker)
    return dict(lock=hashlib.sha256(lock).hexdigest(),preload=hashlib.sha256(worker).hexdigest())


def snapshot(request, config_digest, dest):
    CACHE.mkdir(exist_ok=True,parents=True)
    with (httpx.Client(timeout=22,follow_redirects=False) as client,
          concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool):
        catalog, raw = download(client,DIRECTORY,"application/json")
        sheet, text = download(client,style_url(request, raw),"text/css")
        files = font_urls(text)
        (dest / sheet["sha256"]).write_bytes(text)
        def fetch(url):
            row, data=download(client,url,"font/woff2")
            require(data.startswith(b"wOF2"), "字体格式不匹配")
            (dest / row["sha256"]).write_bytes(data)
            return row
        records = [sheet,*pool.map(fetch,files)]
        tools = install_tools(client,dest,pool)
    (dest / "manifest.json").write_text(json.dumps(records, sort_keys=True))
    for item in [dest,*dest.rglob("*")]:
        item.chmod(0o755 if item.is_dir() else 0o644)
    return dict(protocol="public-fonts/v1",config_sha256=config_digest, catalog=catalog["sha256"],
                tools=tools,assets=records,scope="build-only",pinned_by_project=False)


@contextlib.contextmanager
def prepare(folder, enabled=True):
    """Failure to stage optional resources must not suppress the original build."""
    with contextlib.ExitStack() as stack:
        receipt = {}
        mount = None
        if enabled and (parsed := nuxt_config(folder)):
            try:
                if request := google_fonts(parsed[0]):
                    folder=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="yz-build-")))
                    receipt = snapshot(request, parsed[1], folder)
                    mount = folder
            except FAILURES as exc:
                receipt = dict(protocol="public-fonts/v1",state="unavailable",failure=type(exc).__name__)
        yield mount,receipt


def worker_budget():
    path = ROOT / "scripts/fusion-runner/build-workers.cjs"
    return dict(protocol="node-build-workers/v1", scope="build-only", cpu_quota=2,
                preload_sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def build_env(mount,large=False):
    options=[]
    if large:
        options.extend(["--max-old-space-size=3072", "--require=/yz-build-workers.cjs"])
    if mount:
        options.append("--require=/yz-build-cache/offline.cjs")
    return ("-e","NODE_OPTIONS=" + " ".join(options)) if options else ()
