"""Materialize public, version-locked Go dependencies for a completely offline build.

Only public snapshots with an explicit go.mod and both go.sum entries for every
required version are eligible. No repository tool, script or toolchain is run here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import tempfile
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ..settings import ROOT
from .formats import require

PART = re.compile(r"[A-Za-z0-9_~-][A-Za-z0-9_.~-]*")
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?")
SUM = re.compile(r"h1:[A-Za-z0-9+/]{43}=")
# Same file limits as cmd/go's x/mod/zip. No cap on the number of modules.
LIMIT = {"mod": 16 << 20, "zip": 500 << 20, "info": 1 << 20}
PROXY = "https://proxy.golang.org"
ARCHIVE = "storage.googleapis.com"


def fingerprint(b):
    return hashlib.sha256(b).hexdigest()


def locked(files):
    """Return None for unsupported module grammar. Leave it to the regular runner."""
    try:
        text = files["go.mod"].decode("utf-8")
        lines = files["go.sum"].decode("utf-8").splitlines()
    except (KeyError, UnicodeError):
        return None
    if not lines or any(
        '"' in line.split("//", 1)[0] or chr(96) in line.split("//", 1)[0]
        for line in text.splitlines()
    ):
        return None
    checks = {}
    for line in lines:
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3 or not SUM.fullmatch(parts[2]):
            return None
        name, version, digest = parts
        if (name, version) in checks:
            return None
        checks[name, version] = digest
    modules = {}
    block = ""
    modern = False
    for raw in text.splitlines():
        parts = raw.split("//", 1)[0].split()
        if not parts:
            continue
        if block:
            if parts == [")"]:
                block = ""
                continue
            key = block
        else:
            key = parts.pop(0)
            if key not in {
                "go",
                "module",
                "tool",
                "require",
                "exclude",
                "godebug",
                "retract",
            }:
                return None
            if parts == ["("]:
                block = key
                continue
        if key == "go":
            match = re.fullmatch(r"1\.(\d+)(?:\.\d+)?", " ".join(parts))
            modern = bool(match and int(match[1]) >= 17)
        if key != "require":
            continue
        if len(parts) != 2:
            return None
        name, version = parts
        components = name.split("/")
        if (
            name in modules
            or not VERSION.fullmatch(version)
            or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", components[0])
            or any(not PART.fullmatch(x) or x.endswith(".") for x in components)
            or (name, version) not in checks
            or (name, version + "/go.mod") not in checks
        ):
            return None
        modules[name] = (
            version,
            checks[name, version],
            checks[name, version + "/go.mod"],
        )
    if block or not modern or not modules:
        return None
    return modules


def escaped(value):
    return re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), value)


def validated(path, kind, name, version, expected):
    """Go dirhash.Hash1 over sorted filenames. Never extract remote archives."""
    try:
        if (
            not path.is_file()
            or path.is_symlink()
            or not 0 < path.stat().st_size <= LIMIT[kind]
        ):
            return False
        if kind == "info":
            meta = json.loads(path.read_bytes())
            return isinstance(meta, dict) and meta.get("Version") == version
        h = hashlib.sha256()
        if kind == "mod":
            h.update((fingerprint(path.read_bytes()) + "  go.mod\n").encode())
        else:
            prefix = f"{name}@{version}/"
            with zipfile.ZipFile(path) as z:
                entries = sorted(z.infolist(), key=lambda item: item.filename)
                if not entries or sum(e.file_size for e in entries) > LIMIT["zip"]:
                    return False
                prev = None
                for e in entries:
                    text = e.filename
                    if (
                        not text.startswith(prefix)
                        or text == prev
                        or "\\" in text
                        or any(ord(c) < 32 for c in text)
                        or e.orig_filename != text
                        or any(
                            k in ("", ".", "..")
                            for k in text[len(prefix) :].rstrip("/").split("/")
                        )
                        or stat.S_IFMT(e.external_attr >> 16)
                        not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or e.flag_bits & 1
                    ):
                        return False
                    with z.open(e) as file:
                        file_hash = hashlib.file_digest(file, "sha256").hexdigest()
                    h.update((file_hash + "  " + text + "\n").encode())
                    prev = text
        return expected == "h1:" + base64.b64encode(h.digest()).decode()
    except (
        OSError,
        ValueError,
        NotImplementedError,
        RuntimeError,
        EOFError,
        zipfile.BadZipFile,
        zlib.error,
        RecursionError,
    ):
        return False


def fetch(client, url, kind, dest):
    """Only follow the official proxy's public HTTPS object redirect."""
    for hop in range(2):
        with client.stream("GET", url) as answer:
            if not hop and answer.is_redirect:
                url = answer.headers.get("location", "")
                ref = urlsplit(url)
                require(
                    ref.scheme == "https"
                    and ref.netloc == ARCHIVE
                    and ref.path.startswith("/proxy-golang-org-prod/")
                    and not ref.fragment,
                    "未采用非标准模块存储地址",
                )
                continue
            answer.raise_for_status()
            require(answer.status_code == 200, "模块下载未完成")
            with dest.open("wb") as stream:
                for block in answer.iter_bytes(65536):
                    require(
                        stream.tell() + len(block) <= LIMIT[kind],
                        "模块包超出 Go 格式上限",
                    )
                    stream.write(block)
            return
    raise ValueError("模块地址未解析")


def material(client, folder, dest, name, row, kind):
    version, zip_hash, mod_hash = row
    rel = f"{escaped(name)}/@v/{escaped(version)}.{kind}"
    expected = {"zip": zip_hash, "mod": mod_hash, "info": version}[kind]
    token = fingerprint((rel + "\0" + expected).encode())
    cached = folder / token
    target = dest / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if cached.is_file() and not cached.is_symlink():
        try:
            with cached.open("rb") as src, target.open("xb") as dst:
                import shutil

                shutil.copyfileobj(src, dst)
            if validated(target, kind, name, version, expected):
                return True
        except OSError:
            pass
        target.unlink(missing_ok=True)
    for attempt in range(4):
        try:
            fetch(client, PROXY + "/" + rel, kind, target)
            require(
                validated(target, kind, name, version, expected),
                "模块内容与 go.sum 或版本不符",
            )
            break
        except (ValueError, OSError):
            target.unlink(missing_ok=True)
            raise
        except httpx.HTTPError as err:
            target.unlink(missing_ok=True)
            if (
                attempt == 3
                or isinstance(err, httpx.HTTPStatusError)
                and err.response.status_code in (400, 401, 403, 404, 410)
            ):
                raise ValueError("模块源传输失败 " + type(err).__name__) from None
            time.sleep(0.4 * 2**attempt)
    try:
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as stream:
            path = Path(stream.name)
            try:
                with target.open("rb") as file:
                    import shutil

                    shutil.copyfileobj(file, stream)
                stream.flush()
                os.replace(path, cached)
            finally:
                path.unlink(missing_ok=True)
    except OSError:
        # The ephemeral copy was already verified. A failed cache write is
        # not a missing dependency and must not remove the usable material.
        pass
    return False


def graph_entries(files, modules):
    # Even in a pruned graph an older module can make cmd/go read go.mod
    # from a lower version. Fetch only manifests named by the submitted lock.
    for line in files["go.sum"].decode().splitlines():
        if not line.strip():
            continue
        name, encoded, checksum = line.split()
        if not encoded.endswith("/go.mod"):
            continue
        version = encoded[:-7]
        if modules.get(name, (None,))[0] == version:
            continue
        parts = name.split("/")
        if (
            VERSION.fullmatch(version)
            and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", parts[0])
            and all(PART.fullmatch(x) and not x.endswith(".") for x in parts)
        ):
            yield name, (version, None, checksum)


def prepare(directory, files, modules, record, progress=None):
    cache = ROOT / ".cache" / "runner-packages" / "go-v1"
    cache.mkdir(parents=True, exist_ok=True)
    dest = directory / "proxy"
    dest.mkdir()
    row = {
        "stack": "go",
        "source": "go-material",
        "protocol": 1,
        "manifest": fingerprint(files["go.mod"]),
        "lock": fingerprint(files["go.sum"]),
        "modules": len(modules),
        "artifacts": 0,
        "cached": 0,
        "graph": 0,
        "graph_cached": 0,
        "graph_unavailable": 0,
        "state": "fetching",
        "errors": {},
        "verified": False,
        "network": "none during install",
    }
    record.append(row)
    start = time.monotonic()
    try:
        with (
            httpx.Client(
                timeout=httpx.Timeout(45, connect=12),
                follow_redirects=False,
                headers={"Accept-Encoding": "identity"},
            ) as client,
            ThreadPoolExecutor(max_workers=10) as pool,
        ):
            tasks = {
                pool.submit(material, client, cache, dest, name, part, ext): ext
                for name, part in modules.items()
                for ext in ("info", "mod", "zip")
            }
            for name, part in sorted(set(graph_entries(files, modules))):
                tasks[pool.submit(material, client, cache, dest, name, part, "mod")] = (
                    "graph"
                )
            for future in as_completed(tasks):
                if tasks[future] == "graph":
                    try:
                        hit = future.result()
                    except (OSError, ValueError, RuntimeError):
                        row["graph_unavailable"] += 1
                    else:
                        row["graph"] += 1
                        row["graph_cached"] += int(hit)
                    continue
                try:
                    hit = future.result()
                except (OSError, ValueError, RuntimeError) as exc:
                    label = (
                        str(exc)
                        if type(exc) is ValueError
                        and str(exc).startswith(("模块", "未采用"))
                        else type(exc).__name__
                    )
                    key = tasks[future] + " " + label
                    row["errors"][key] = row["errors"].get(key, 0) + 1
                else:
                    row["artifacts"] += 1
                    row["cached"] += int(hit)
                if progress:
                    progress(dict(row, errors=row["errors"].copy()))
        require(
            not row["errors"] and row["artifacts"] == 3 * row["modules"],
            "Go 模块材料未完全取得",
        )
        # Retain a terminal, non-passing state if even the next tool lookup
        # fails. Only the independent offline readback can mark this verified.
        row["state"] = "blocked"
        row["prepared"] = True
        return row
    finally:
        if row["state"] == "fetching":
            row["state"] = "blocked"
        row["duration_ms"] = round((time.monotonic() - start) * 1000)


def recipe(original):
    marker = "RUN go mod download && go mod verify"
    require(original.count(marker) == 1, "缺少 Go 标准安装步骤")
    return original.replace(
        marker,
        "RUN --network=none --mount=type=bind,source=proxy,target=/opt/yz-proxy,ro "
        "cp go.sum /tmp/original.sum && cp go.mod /tmp/original.mod "
        "&& GOPROXY=file:///opt/yz-proxy go mod download && GOPROXY=off go mod verify "
        "&& cmp go.mod /tmp/original.mod && cmp go.sum /tmp/original.sum",
    )


def install(command, row):
    import subprocess

    # The network phase has already completed. Bound a stalled local tool separately.
    started = time.monotonic()
    row["state"] = "blocked"
    try:
        result = subprocess.run(command, timeout=600, capture_output=True, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        row["installation"] = type(exc).__name__
        raise ValueError("Go 离线校验未完成") from None
    finally:
        row["install_ms"] = round((time.monotonic() - started) * 1000)
    row["exit_code"] = result.returncode
    row["log_sha256"] = fingerprint(result.stderr)
    return result


def check_listing(raw, files, modules):
    expected = [fingerprint(files[k]) + "  " + k for k in ("go.mod", "go.sum")]
    text = raw.decode("utf-8").splitlines()
    require(
        text[:2] == expected and text[-1:] == ["all modules verified"],
        "Go 缓存的声明或校验结果不一致",
    )
    stream = "\n".join(text[2:-1])
    data = {}
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(stream):
        item, pos = decoder.raw_decode(stream, pos)
        require(
            isinstance(item, dict)
            and "Error" not in item
            and isinstance(item.get("Path"), str)
            and item["Path"] not in data,
            "Go 缓存记录有缺失或重复",
        )
        data[item["Path"]] = item.get("Version"), item.get("Sum"), item.get("GoModSum")
        while pos < len(stream) and stream[pos].isspace():
            pos += 1
    require(data == modules, "Go 缓存未完整对应模块和锁文件")
    return fingerprint(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def recheck(image, files, modules, record):
    """Verify presence and both sums even on cache hits. No source or network."""
    import subprocess

    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "Go 镜像标识不明确")
    row = dict(
        stack="go",
        source="go-integrity",
        protocol=1,
        mod_sha256=fingerprint(files["go.mod"]),
        lock=fingerprint(files["go.sum"]),
        image=image,
        modules=len(modules),
        network="none",
        state="blocked",
    )
    record.append(row)
    started = time.monotonic()
    try:
        response = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--read-only",
                "--user",
                "65534:65534",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=64",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=128m",
                "-w",
                "/deps",
                "--entrypoint",
                "/bin/sh",
                image,
                "-ec",
                "export GOPROXY=off GOENV=off GOTOOLCHAIN=local GOSUMDB=off; "
                "sha256sum go.mod go.sum; go mod download -json; go mod verify",
            ],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=600,
        )
        row["exit_code"] = response.returncode
        row["log_sha256"] = fingerprint(response.stdout)
        require(response.returncode == 0, "Go 模块缓存无法在离线环境使用")
        row["listing"] = check_listing(response.stdout, files, modules)
        row.update(state="verified")
    except (ValueError, OSError, subprocess.TimeoutExpired, RecursionError) as exc:
        row["error"] = type(exc).__name__
        raise ValueError("Go 缓存和锁定声明未完成逐项复核") from None
    finally:
        row["duration_ms"] = round((time.monotonic() - started) * 1000)
