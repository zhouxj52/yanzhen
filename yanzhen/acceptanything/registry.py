"""Recover a managed library image by digest through an operator-installed crane.

Use only the runner's fixed mirror. Never pass a repository URL to crane. Never
install its placeholder tag in Docker. No container is started by this module.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from .formats import require

LOG = ContextVar("registry_log", default=None)
LIBRARY = re.compile(
    r"(?:python|golang|node|composer|php|redis|postgres|mariadb|mysql|nginx):[0-9A-Za-z][0-9A-Za-z_.-]{0,126}"
)
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
PREFIX = "mirror.gcr.io/library/"


@contextmanager
def tracing(events):
    token = LOG.set(events)
    try:
        yield
    finally:
        LOG.reset(token)


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def unique(pairs):
    out = dict(pairs)
    require(len(out) == len(pairs), "镜像元数据包含重复项")
    return out


def descriptor(raw, expected):
    require(sha(raw) == expected, "解析出的镜像清单摘要不一致")
    doc = json.loads(raw, object_pairs_hook=unique)
    require(
        doc["schemaVersion"] == 2 and isinstance(doc["layers"], list) and doc["layers"],
        "缺少单一镜像清单",
    )
    for part in [doc["config"], *doc["layers"]]:
        require(
            isinstance(part, dict)
            and DIGEST.fullmatch(part.get("digest", ""))
            and not part.get("urls")
            and type(part["size"]) is int
            and part["size"] > 0,
            "镜像包含未确认的层",
        )
    return doc


def repack(raw, output, doc, arch):
    """Rebuild a minimal docker-archive; ignore remote filenames and RepoTags."""
    config = doc["config"]["digest"]
    tag = "yz-runtime:" + config[7:]
    with tarfile.open(raw, "r:") as src, tarfile.open(output, "w") as dst:
        members = {item.name: item for item in src}
        require(
            len(members) == len(src.getmembers())
            and all(
                m.isfile()
                and not m.issparse()
                and re.fullmatch(r"[-A-Za-z0-9_.:]+", m.name)
                and m.name not in (".", "..")
                for m in members.values()
            ),
            "镜像成员类型或名称异常",
        )
        require(0 < members["manifest.json"].size <= 4 << 20, "镜像索引异常")
        listing = json.load(src.extractfile("manifest.json"), object_pairs_hook=unique)
        require(isinstance(listing, list) and len(listing) == 1, "镜像归档含有多个目标")
        item = listing[0]
        require(
            isinstance(item["Layers"], list)
            and len(item["Layers"]) == len(doc["layers"])
            and set(members) == {"manifest.json", item["Config"], *item["Layers"]},
            "清单与归档成员不一致",
        )
        raw_config = src.extractfile(item["Config"])
        require(
            members[item["Config"]].size == doc["config"]["size"] <= 16 << 20,
            "配置尺寸不符",
        )
        config_bytes = raw_config.read()
        require(sha(config_bytes) == config, "镜像配置摘要不符")
        meta = json.loads(config_bytes, object_pairs_hook=unique)
        require(
            meta["os"] == "linux"
            and meta["architecture"] == arch
            and len(meta["rootfs"]["diff_ids"]) == len(doc["layers"]),
            "镜像与运行平台不符",
        )

        def put(name, data):
            f = tarfile.TarInfo(name)
            f.size = len(data)
            dst.addfile(f, io.BytesIO(data))

        put(config, config_bytes)
        included = set()
        paths = []
        for location, part in zip(item["Layers"], doc["layers"], strict=True):
            f = members[location]
            require(f.size == part["size"], "镜像层尺寸不符")
            file = src.extractfile(f)
            require(
                "sha256:" + hashlib.file_digest(file, "sha256").hexdigest()
                == part["digest"],
                "镜像层摘要不符",
            )
            path = part["digest"][7:] + ".tar.gz"
            paths.append(path)
            if path not in included:
                entry = tarfile.TarInfo(path)
                entry.size = f.size
                dst.addfile(entry, src.extractfile(f))
                included.add(path)
        put(
            "manifest.json",
            json.dumps(
                [{"Config": config, "RepoTags": [tag], "Layers": paths}]
            ).encode(),
        )
    return config, tag


def run(exe, args, directory, timeout):
    # The original Docker daemon configuration is only used for docker load/inspect.
    # Do not inherit a credential store, auth helper or cloud identity in crane.
    env = {
        k: v
        for k, v in os.environ.items()
        if k.lower()
        in {
            "https_proxy",
            "http_proxy",
            "no_proxy",
            "all_proxy",
            "ssl_cert_file",
            "ssl_cert_dir",
            "tmpdir",
            "systemroot",
        }
    }
    env.update(HOME=str(directory), DOCKER_CONFIG=str(directory), PATH=os.defpath)
    with tempfile.TemporaryFile() as f:
        r = subprocess.run(
            [exe, *args],
            cwd=directory,
            env=env,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            stdout=f,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        require(not r.returncode and f.tell() <= 4 << 20, "镜像客户端未返回有效回执")
        f.seek(0)
        return f.read()


def verify_daemon(call, private, config, platform, directory):
    """The classic image store reports a config ID; containerd reports a manifest ID.
    In either store, bind the actual exported config and effective platform.
    """
    actual = call(
        "image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", private
    )
    image, os_arch = actual.split()
    require(DIGEST.fullmatch(image) and os_arch == platform, "安装后镜像平台不符")
    if image != config:
        exported = directory / "verify.tar"
        call("image", "save", "-o", str(exported), private, timeout=300)
        with tarfile.open(exported, "r:") as archive:
            meta = archive.getmember("manifest.json")
            require(meta.isfile() and meta.size <= 4 << 20, "容器导出清单异常")
            listing = json.load(archive.extractfile(meta), object_pairs_hook=unique)
            require(
                len(listing) == 1 and private in (listing[0].get("RepoTags") or []),
                "容器导出目标不同",
            )
            part = archive.getmember(listing[0]["Config"])
            require(
                part.isfile()
                and part.size <= 16 << 20
                and sha(archive.extractfile(part).read()) == config,
                "容器导出内容与固定清单不符",
            )
        require(
            call(
                "image",
                "inspect",
                "--format",
                "{{.Id}} {{.Os}}/{{.Architecture}}",
                private,
            )
            == actual,
            "校验过程中镜像已变化",
        )
    return image


def bridge(tag, aliases, local, call):
    if not LIBRARY.fullmatch(tag) or PREFIX + tag not in aliases:
        return None
    directory = shutil.which("crane")
    if not directory or not os.path.isabs(directory):
        return None
    events = LOG.get()
    row = {
        "stack": "runtime",
        "source": "oci-bridge",
        "protocol": 1,
        "requested": tag,
        "registry": PREFIX[:-1],
        "state": "blocked",
        "network": "public",
        "steps": [],
    }
    if events is not None:
        events.append(row)
    start = time.monotonic()
    try:
        machine = call("info", "--format", "{{.Architecture}}")
        arch = {
            "arm64": "arm64",
            "aarch64": "arm64",
            "x86_64": "amd64",
            "amd64": "amd64",
        }.get(machine)
        require(arch, "无法确认容器运行平台")
        platform = "linux/" + arch
        row["platform"] = platform
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            src = PREFIX + tag
            for attempt in range(3):
                try:
                    pin = (
                        run(
                            directory, ["digest", "--platform", platform, src], home, 60
                        )
                        .decode("ascii")
                        .strip()
                    )
                    break
                except (OSError, subprocess.TimeoutExpired, ValueError):
                    if attempt == 2:
                        raise
                    time.sleep(1 + attempt)
            require(DIGEST.fullmatch(pin), "基础镜像摘要无效")
            fixed = src.split(":", 1)[0] + "@" + pin
            row["manifest"] = pin
            row["steps"].append("resolved")
            raw = run(directory, ["manifest", "--platform", platform, fixed], home, 60)
            doc = descriptor(raw, pin)
            config = doc["config"]["digest"]
            private = "yz-runtime:" + config[7:]
            row.update(
                config=config,
                layer_digests=[x["digest"] for x in doc["layers"]],
                tag=private,
            )
            row["steps"].append("pinned")
            prior = local(private)
            if not prior:
                run(
                    directory,
                    ["pull", "--platform", platform, fixed, "source.tar"],
                    home,
                    600,
                )
                confirmed, name = repack(
                    home / "source.tar", home / "load.tar", doc, arch
                )
                require((confirmed, name) == (config, private), "重建镜像摘要不同")
                row["steps"].append("validated")
                require(local(private) in (None, config), "本地镜像标记已变更")
                call(
                    "image",
                    "load",
                    "--quiet",
                    "-i",
                    str(home / "load.tar"),
                    timeout=300,
                )
                row["steps"].append("loaded")
            else:
                row["steps"].append("reused")
            image = verify_daemon(call, private, config, platform, home)
            row["steps"].append("inspected")
            row.update(state="confirmed", image=image)
            return image, private
    except (
        OSError,
        ValueError,
        AttributeError,
        KeyError,
        TypeError,
        UnicodeError,
        subprocess.TimeoutExpired,
        tarfile.TarError,
        EOFError,
    ) as exc:
        row["error"] = type(exc).__name__
        return None
    finally:
        row["duration_ms"] = round(1000 * (time.monotonic() - start))
