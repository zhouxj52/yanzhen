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
import tarfile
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


def directives(mod):
    # Go tokenizes '(' separately, so "replace(" also opens a directive block.
    return set(
        re.findall(
            rb"(?m)^[ \t\r]*(replace|toolchain)\b", mod.removeprefix(b"\xef\xbb\xbf")
        )
    )


def remote(name):
    parts = name.split("/")
    return (
        name != "golang.org/toolchain"
        and not parts[0].endswith((".localhost", ".local", ".internal"))
        and not re.fullmatch("[.0-9]+", parts[0])
        and not name.startswith("-")
        and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", parts[0])
        and all(PART.fullmatch(x) and not x.endswith(".") for x in parts)
    )


def pinned(name, version):
    """Canonical module versions only. Never resolve a query, branch or revision."""
    if not remote(name) or not VERSION.fullmatch(version):
        return False
    core, _, suffix = version.removesuffix("+incompatible").partition("-")
    if any(len(n) > 1 and n.startswith("0") for n in core[1:].split(".")):
        return False
    if suffix and any(
        not s or (s.isdigit() and s.startswith("0") and len(s) > 1)
        for s in suffix.split(".")
    ):
        return False
    major = core.split(".", 1)[0]
    if name.startswith("gopkg.in/"):
        dotted = re.search(r"\.(v(?:0|[1-9][0-9]*))(?:-unstable)?$", name)
        return dotted and (
            dotted[1] == major or dotted[1] == "v1" and version.startswith("v0.0.0-")
        )
    if re.search(r"/v[0-9.]+$", name):
        return major not in ("v0", "v1") and name.endswith("/" + major)
    return major in ("v0", "v1") or version.endswith("+incompatible")


def locked(files):
    """Return the actual modules cmd/go must read. Never fall back for replace."""
    result = resolve(files)
    return result[0] if result else None


def resolve(files):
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

    required, rules = {}, {}
    block = ""
    rules_before = 0
    modern = False
    main = None
    replacing = b"replace" in directives(files["go.mod"])
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if block:
            if parts == [")"]:
                if block == "replace" and len(rules) == rules_before:
                    return None
                block = ""
                continue
            key = block
        else:
            if line.endswith("("):
                block = line[:-1].strip()
                rules_before = len(rules)
                if block not in {
                    "require",
                    "replace",
                    "tool",
                    "exclude",
                    "godebug",
                    "retract",
                }:
                    return None
                if replacing and block == "exclude":
                    return None
                continue
            key = parts.pop(0)
        if key == "go":
            match = re.fullmatch(r"1\.([0-9]{1,3})(?:\.[0-9]+)?", " ".join(parts))
            if modern or not match or int(match[1]) < 17:
                return None
            modern = True
        elif key == "module":
            if len(parts) != 1 or main is not None:
                return None
            main = parts[0]
        elif key == "require":
            if len(parts) != 2 or not pinned(*parts) or parts[0] in required:
                return None
            required[parts[0]] = parts[1]
        elif key == "replace":
            if not replacing or len(parts) not in (4, 5) or parts[-3] != "=>":
                return None
            source = parts[0]
            old = parts[1] if len(parts) == 5 else None
            name, version = parts[-2:]
            if (
                source in rules
                or (old and not pinned(source, old))
                or not pinned(name, version)
            ):
                return None
            rules[source] = old, name, version
        elif key not in {"tool", "godebug", "retract"} and not (
            key == "exclude" and not replacing
        ):
            return None

    if (
        block
        or not modern
        or not required
        or not main
        or main in required
        or replacing != bool(rules)
        or rules.keys() - required.keys()
    ):
        return None
    modules = {}
    bindings = []
    for source, requested in required.items():
        name, version = source, requested
        if source in rules:
            old, target, new = rules[source]
            # A version-qualified replacement is not a downgrade instruction for
            # another selected version. A stale same-path rule may have no sums.
            if old is None or old == requested:
                if target != source and target in required:
                    return None
                name, version = target, new
            elif target != source:
                return None
            bindings.append([source, requested, old, target, new])
        if (
            name in modules
            or name == main
            or (name, version) not in checks
            or (name, version + "/go.mod") not in checks
        ):
            return None
        modules[name] = (
            version,
            checks[name, version],
            checks[name, version + "/go.mod"],
        )
    return modules, bindings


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
        if pinned(name, version):
            yield name, (version, None, checksum)


def prepare(directory, files, modules, record, progress=None):
    require(modules and modules == locked(files), "Go 材料与锁文件不一致")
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
        "export GOENV=off GOTOOLCHAIN=local GOWORK=off GOSUMDB=off GOVCS='*:off' GONOPROXY=none "
        "&& cp go.sum /tmp/original.sum && cp go.mod /tmp/original.mod "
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

    def unique(keys):
        value = dict(keys)
        require(len(value) == len(keys), "Go 缓存字段重复")
        return value

    decoder = json.JSONDecoder(object_pairs_hook=unique)
    pos = 0
    while pos < len(stream):
        item, pos = decoder.raw_decode(stream, pos)
        require(
            isinstance(item, dict)
            and "Error" not in item
            and "Replace" not in item
            and isinstance(item.get("Path"), str)
            and item["Path"] not in data,
            "Go 缓存记录有缺失或重复",
        )
        data[item["Path"]] = item.get("Version"), item.get("Sum"), item.get("GoModSum")
        while pos < len(stream) and stream[pos].isspace():
            pos += 1
    require(data == modules == locked(files), "Go 缓存未完整对应模块和锁文件")
    return fingerprint(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def cache_paths(name, version):
    """Module cache paths differ from the proxy's decoded zip entry names."""
    path, ver = escaped(name), escaped(version)
    base = "cache/download/" + path + "/@v/" + ver
    return (base + ".zip", base + ".mod", path + "@" + ver)


def check_cache(stream, name, module):
    """Read one bounded cache entry from a read-only image. Never unpack a tree."""
    import shutil

    version, zip_sum, mod_sum = module
    zip_path, mod_path, folder = cache_paths(name, version)
    remaining = {zip_path: ("zip", zip_sum), mod_path: ("mod", mod_sum)}
    files = {}
    size = 0
    with (
        tarfile.open(fileobj=stream, mode="r|") as archive,
        tempfile.TemporaryDirectory() as tmp,
    ):
        for member in archive:
            key = member.name
            if member.isdir() and (key == folder or key.startswith(folder + "/")):
                continue
            require(member.isfile() and member.size >= 0, "Go 缓存含非普通文件")
            with archive.extractfile(member) as src:
                if key in remaining:
                    kind, expected = remaining.pop(key)
                    require(member.size <= LIMIT[kind], "Go 缓存文件超出格式上限")
                    path = Path(tmp) / kind
                    with path.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                    require(
                        validated(path, kind, name, version, expected),
                        "Go 替换模块缓存内容不一致",
                    )
                else:
                    size += member.size
                    require(
                        key.startswith(folder + "/") and size <= LIMIT["zip"],
                        "Go 缓存目录内容异常",
                    )
                    rel = key[len(folder) + 1 :]
                    require(
                        not any(x in ("", ".", "..") for x in rel.split("/"))
                        and not any(ord(c) < 32 or c == "\\" for c in rel)
                        and rel not in files,
                        "Go 缓存文件名异常",
                    )
                    files[rel] = hashlib.file_digest(src, "sha256").hexdigest()
    require(not remaining and files, "Go 替换模块缓存不完整")
    h = hashlib.sha256()
    for rel, value in sorted(files.items()):
        h.update(f"{value}  {name}@{version}/{rel}\n".encode())
    require(
        "h1:" + base64.b64encode(h.digest()).decode() == zip_sum,
        "Go 替换模块解压目录有变化",
    )


def verify_replaced(command, files, modules):
    """cmd/go verifies the original build list and can skip replacement bytes."""
    import subprocess

    resolved = resolve(files)
    require(resolved and resolved[0] == modules, "Go 模块声明无法复核")
    bindings = resolved[1]
    if not bindings:
        return {}
    checked = []
    for _, selected, old, name, new in bindings:
        if old is not None and old != selected:
            continue
        # Use positional args, never interpolate paths in shell source. Check
        # one module at a time so archive bytes do not accumulate across a graph.
        with tempfile.TemporaryFile() as stream:
            result = subprocess.run(
                [
                    *command,
                    (
                        "export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off; "
                        'cd "$(go env GOMODCACHE)"; tar -cf - "$@"'
                    ),
                    "verify",
                    *cache_paths(name, new),
                ],
                check=False,
                stdout=stream,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                timeout=600,
            )
            require(result.returncode == 0, "Go 替换模块未在镜像缓存中找到")
            stream.seek(0)
            check_cache(stream, name, modules[name])
        checked.append([name, *modules[name]])
    targets = {item[0] for item in checked}
    return {
        "replacement_check": {
            "protocol": 1,
            "rules": bindings,
            "verified": checked,
            "unchanged": [
                [name, *row] for name, row in modules.items() if name not in targets
            ],
        }
    }


def recheck(image, files, modules, record):
    """Verify presence and both sums even on cache hits. No source or network."""
    import subprocess

    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "Go 镜像标识不明确")
    row = {
        "stack": "go",
        "source": "go-integrity",
        "protocol": 1,
        "mod_sha256": fingerprint(files["go.mod"]),
        "lock": fingerprint(files["go.sum"]),
        "image": image,
        "modules": len(modules),
        "network": "none",
        "state": "blocked",
    }
    record.append(row)
    started = time.monotonic()
    try:
        command = [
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
        ]
        response = subprocess.run(
            [
                *command,
                (
                    "export GOPROXY=off GOENV=off GOWORK=off GOTOOLCHAIN=local GOSUMDB=off GOVCS='*:off'; "
                    "sha256sum go.mod go.sum; go mod download -json; go mod verify"
                ),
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
        row.update(verify_replaced(command, files, modules))
        row.update(state="verified")
    except (
        ValueError,
        OSError,
        subprocess.TimeoutExpired,
        RecursionError,
        tarfile.TarError,
        EOFError,
    ) as exc:
        row["error"] = type(exc).__name__
        raise ValueError("Go 缓存和锁定声明未完成逐项复核") from None
    finally:
        row["duration_ms"] = round((time.monotonic() - started) * 1000)
