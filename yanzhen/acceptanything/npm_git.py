"""Turn fixed public GitHub sources into npm archives without running repository code.

Only the controlled deps() path may consume these manifests. Other importers
must not feed the original Git declaration to npm, which discards Git SRI.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import time
import zlib

import httpx

from ..settings import ROOT
from .npm_workspace import unique
from .pnpm import GROUPS, NAME, integrity

PACK = ROOT / "scripts" / "fusion-runner" / "pack-npm-source.cjs"
GIT = re.compile(
    r"git\+https://(?:(?P<user>[A-Za-z0-9_-]+)@)?github\.com/"
    r"(?P<owner>[A-Za-z0-9_-]+)/(?P<repo>[A-Za-z0-9_][A-Za-z0-9_.-]*)"
    r"\.git#(?P<commit>[a-f0-9]{40})"
)
FIELDS = (*GROUPS, "peerDependencies")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.-]+)?"
NODE = re.compile("node_modules/" + NAME + "(?:/node_modules/" + NAME + ")*")


class Blocked(ValueError):
    """Only fixed reasons. Never include a URL, user ID or npm output."""


def need(ok, message):
    if not ok:
        raise Blocked(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def projection(files):
    """Rebuild the install-only copy, checking the whole graph before any I/O."""
    spec = json.loads(files["package.json"], object_pairs_hook=unique)
    lock = json.loads(files["package-lock.json"], object_pairs_hook=unique)
    table = lock.get("packages")
    need(
        lock.get("lockfileVersion") == 3
        and isinstance(table, dict)
        and isinstance(table.get(""), dict)
        and "dependencies" not in lock
        and not any(
            item.get(key)
            for item in (spec, table[""])
            for key in (
                "workspaces",
                "pnpm",
                "bundleDependencies",
                "bundledDependencies",
            )
        )
        and not spec.get("resolutions")
        and str(spec.get("packageManager", "npm@")).startswith("npm@")
        and all(spec.get(k) == table[""].get(k) for k in ("name", "version", *FIELDS)),
        "npm Git 依赖需要同步的单根 v3 锁",
    )
    pins = {}
    for location, row in table.items():
        need(
            isinstance(row, dict)
            and (not location or NODE.fullmatch(location))
            and not any(row.get(k) for k in ("link", "inBundle", "workspaces")),
            "npm Git 混合依赖树包含未绑定的包",
        )
        for field in FIELDS:
            relations = row.get(field, {})
            need(isinstance(relations, dict), "npm 依赖声明格式无效")
            for name, ref in relations.items():
                need(
                    re.fullmatch(NAME, name) and isinstance(ref, str),
                    "npm 依赖声明格式无效",
                )
                if re.fullmatch(r"[\w.^~<>=*| +_-]+", ref):
                    continue
                origin = GIT.fullmatch(ref)
                key = "node_modules/" + name
                entry = table.get(key)
                need(
                    not location
                    and field in ("dependencies", "devDependencies")
                    and origin
                    and origin["user"] in (None, origin["owner"])
                    and key not in pins
                    and isinstance(entry, dict)
                    and entry.get("resolved") == ref
                    and not entry.get("optional")
                    and not entry.get("hasInstallScript")
                    and entry.get("name", name) == name
                    and integrity(entry.get("integrity"))
                    and entry["integrity"].startswith("sha512-"),
                    "npm Git 依赖需公开 GitHub 地址、完整提交及相同的 SHA512 锁",
                )
                archive = "locked/" + sha(entry["integrity"].encode()) + ".tgz"
                pins[key] = dict(
                    commit=origin["commit"],
                    url=f"https://codeload.github.com/{origin['owner']}/{origin['repo']}/tar.gz/{origin['commit']}",
                    archive=archive,
                    group=field,
                    expected={
                        "name": name,
                        "version": entry.get("version"),
                        **{
                            k: entry[k]
                            for k in (
                                "dependencies",
                                "peerDependencies",
                                "optionalDependencies",
                            )
                            if k in entry
                        },
                    },
                    integrity=entry["integrity"],
                )
    need(pins, "未找到与清单对应的 npm Git 锁")
    for key, row in table.items():
        if not key:
            continue
        name = row.get("name", key.rsplit("node_modules/", 1)[1])
        version = row.get("version")
        need(
            isinstance(name, str)
            and re.fullmatch(NAME, name)
            and isinstance(version, str)
            and re.fullmatch(VERSION, version)
            and integrity(row.get("integrity"))
            and (
                key in pins
                or row.get("resolved")
                == f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
            ),
            "npm 混合锁需要固定公共来源、版本和完整摘要",
        )
    # Keep public registry aliases in a root override only if the resulting
    # package name and version already appear at the frozen dependency path.
    overrides = spec.get("overrides", {})
    need(isinstance(overrides, dict), "npm 覆盖配置不可信")
    for owner, deps in overrides.items():
        parent = "node_modules/" + owner
        need(
            re.fullmatch(NAME, owner)
            and parent in table
            and parent not in pins
            and isinstance(deps, dict),
            "npm 覆盖项未绑定",
        )
        for name, ref in deps.items():
            target = table.get("node_modules/" + name, {})
            need(
                re.fullmatch(NAME, name)
                and "name" in target
                and any(name in table[parent].get(g, {}) for g in FIELDS)
                and ref == "npm:" + target["name"] + "@" + target["version"],
                "npm 覆盖项不是锁定的公开别名",
            )
    for key, item in pins.items():
        replacement = "file:" + item["archive"]
        field, name = item["group"], item["expected"]["name"]
        spec[field][name] = table[""][field][name] = table[key]["resolved"] = (
            replacement
        )
    staged = {
        k: json.dumps(v, sort_keys=True, separators=(",", ":")).encode()
        for k, v in (("package.json", spec), ("package-lock.json", lock))
    }
    return pins, staged


def candidate(root, provenance):
    path = root / "package.json"
    if not path.is_file():
        return
    package = path.read_bytes()
    obj = json.loads(package)
    if not isinstance(obj, dict):
        return
    if not any(
        isinstance(ref, str) and ref.startswith("git+")
        for group in GROUPS
        if isinstance(obj.get(group), dict)
        for ref in obj[group].values()
    ):
        return
    need(
        isinstance(provenance, dict)
        and provenance.get("anonymous") is True
        and re.fullmatch("[a-f0-9]{40}", str(provenance.get("commit", ""))),
        "npm Git 来源仅允许已固定提交的匿名公开快照",
    )
    lock = root / "package-lock.json"
    need(
        lock.is_file()
        and not lock.is_symlink()
        and not path.is_symlink()
        and not any(
            (root / k).exists()
            for k in (
                "pnpm-lock.yaml",
                "npm-shrinkwrap.json",
                "yarn.lock",
                "bun.lock",
                "bun.lockb",
            )
        ),
        "npm Git 依赖需要唯一的 package-lock.json",
    )
    files = {"package.json": package, "package-lock.json": lock.read_bytes()}
    pins, staged = projection(files)
    key = b"npm-git-archive-v1\0" + b"".join(
        hashlib.sha256(raw).digest()
        for raw in (*files.values(), *staged.values(), PACK.read_bytes())
    )
    return key, files, pins, staged


def fetch(url):
    need(
        re.fullmatch(
            r"https://codeload\.github\.com/[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*/tar\.gz/[a-f0-9]{40}",
            url,
        ),
        "拒绝非公开 Git 归档地址",
    )
    with httpx.Client(timeout=45, trust_env=False, follow_redirects=False) as client:
        for attempt in range(3):
            try:
                response = client.get(url)
                need(response.status_code == 200, "GitHub 固定源归档不可匿名直取")
                return response.content
            except httpx.HTTPError:
                if attempt == 2:
                    raise Blocked("公开 Git 依赖归档下载失败") from None
                time.sleep(0.5 * (attempt + 1))


def pack(image, pin, source):
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", image or ""), "npm 打包镜像未固定")
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=80",
        "--memory=1g",
        "--cpus=1",
        "--user=65534:65534",
        "--log-driver=none",
        "--env=HOME=/tmp",
        "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777",
        "--workdir=/tmp",
        "--entrypoint=node",
        image,
        "-e",
        PACK.read_text(),
        pin["commit"],
        json.dumps(pin["expected"], separators=(",", ":")),
    ]
    try:
        job = subprocess.run(
            cmd, input=source, timeout=120, check=False, capture_output=True
        )
    except (subprocess.TimeoutExpired, OSError):
        raise Blocked("离线 npm 封装执行器不可用") from None
    need(
        job.returncode == 0 and job.stdout,
        "离线 npm 封装失败，源归档与声明不符或打包环境不可用",
    )
    return job.stdout


def checked_bytes(raw, expected):
    """Compare npm bytes and the equivalent canonical zlib stream. Never accept a new SRI."""
    need(integrity(expected) and expected.startswith("sha512-"), "npm Git 摘要无效")
    digest = base64.b64decode(expected[7:], validate=True)
    if hashlib.sha512(raw).digest() == digest:
        return raw, "npm"
    # Some Node distributions use a different deflater. Keep every tar byte
    # and npm's gzip header, and require the same locked SHA512 after deflation.
    try:
        need(raw.startswith(b"\x1f\x8b\x08\x00"), "npm 打包格式不匹配")
        codec = zlib.decompressobj(31)
        tar = codec.decompress(raw) + codec.flush()
        need(codec.eof and not codec.unused_data, "npm 打包字节不完整")
        normalized = raw[:10] + zlib.compress(tar, level=9, wbits=31)[10:]
    except zlib.error:
        raise Blocked("npm 打包字节无法复核") from None
    need(
        hashlib.sha512(normalized).digest() == digest, "npm 发行包与 Git 锁 SHA512 不符"
    )
    return normalized, "npm-zlib9"


def stage(directory, image, pins, staged, record):
    work = directory / "staged"
    (work / "locked").mkdir(parents=True)
    for path, data in staged.items():
        (work / path).write_bytes(data)
    for pin in pins.values():
        source = fetch(pin["url"])
        packed, method = checked_bytes(pack(image, pin, source), pin["integrity"])
        (work / pin["archive"]).write_bytes(packed)
        record.append(
            dict(
                stack="js",
                source="npm-git-archive",
                commit=pin["commit"],
                packer=image,
                source_sha256=sha(source),
                package_sha256=sha(packed),
                method=method,
                integrity=pin["integrity"],
                package=pin["expected"]["name"],
                scripts="disabled",
            )
        )


def recipe(text):
    # Give npm only the local, verified tgz references. Restore originals for
    # the existing byte-for-byte source checks after all package manager calls.
    copy = "COPY package*.json ./"
    user = "USER 65534:65534"
    need(
        text.count(copy) == text.count(user) == 1
        and text.count("npm ci ")
        == text.count("--ignore-scripts --no-audit --no-fund --fetch-retries=2")
        == 1,
        "npm 固定源安装模板无法确认",
    )
    return text.replace(copy, "COPY staged/ ./").replace(
        user,
        "RUN --network=none mkdir install-proof && cp package*.json install-proof/\n"
        + copy
        + "\n"
        + user,
    )
