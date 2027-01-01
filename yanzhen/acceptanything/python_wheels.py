"""Recover exact PyPI releases missing Linux wheels without building a checkout.

The regular binary-only attempt runs first. Only a direct, unconditional pin
from that attempt can open this path. The builder never sees the checkout,
another source package, credentials, or a network during source execution.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import (
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import Version

from ..settings import ROOT
from .formats import require

LABEL = "io.yanzhen.python-wheels.v1"
DIGEST = re.compile(r"[a-f0-9]{64}")
PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9_.-]*)==([0-9][a-zA-Z0-9.+-]*)")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}")
SOURCE_URL = re.compile(
    r"https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]{60}/"
    r"([a-zA-Z0-9][a-zA-Z0-9_.+-]*\.(?:tar\.gz|zip))"
)
FAILURES = (
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    OSError,
    httpx.HTTPError,
    subprocess.SubprocessError,
)


def _unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "重复的元数据字段")
    return result


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _pin(text):
    match = PIN.fullmatch(text)
    require(match, "必须为确切版本")
    name, version = match.groups()
    Version(version)
    return canonicalize_name(name, validate=True) + "==" + version


def _manifest(files, profile):
    require(
        profile in ("full", "runtime") and set(files) == {"requirements.txt"},
        "依赖清单不明确",
    )
    manifest = files["requirements.txt"]
    lines, pins = [], {}
    for text in manifest.decode().splitlines():
        if not text.strip():
            continue
        req = Requirement(text)
        require(not req.url and not any(c in text for c in "$\\\0#"), "只允许索引依赖")
        name = canonicalize_name(req.name, validate=True)
        lines.append((name, str(req)))
        if req.marker is None and PIN.fullmatch(name + str(req.specifier)):
            pin = _pin(name + str(req.specifier))
            require(pins.setdefault(name, pin) == pin, "同名依赖版本冲突")
    return manifest, lines, set(pins.values())


def _validate(row, pins):
    require(
        isinstance(row, dict)
        and set(row) == {"pin", "url", "filename", "size", "sha256", "metadata_sha256"},
        "无效的源码证明字段",
    )
    pin = row["pin"]
    require(pin in pins and _pin(pin) == pin, "源码不属于本次清单")
    name, version = pin.split("==")
    match = SOURCE_URL.fullmatch(row["url"])
    require(match and match[1] == row["filename"], "源码发布地址不符")
    require(parse_sdist_filename(match[1]) == (name, Version(version)), "源码文件不符")
    require(
        type(row["size"]) is int
        and row["size"] > 0
        and DIGEST.fullmatch(row["sha256"])
        and DIGEST.fullmatch(row["metadata_sha256"]),
        "源码摘要无效",
    )


def _possible_linux(tag, arch):
    # Compare Docker's explicit target, never the workstation running this
    # agent. Any uncertain ABI, libc version or architecture remains binary.
    platform = tag.platform
    if platform == "any":
        return True
    if "linux" not in platform:
        return False
    if arch is None:
        return True
    machine = {"arm64": "aarch64", "amd64": "x86_64"}[arch]
    match = re.fullmatch(r"(?:manylinux[0-9_]*|linux)_(aarch64|x86_64)", platform)
    return not match or match[1] == machine


def _candidate(client, pin, arch=None):
    name, version = pin.split("==")
    raw = (
        client.get(f"https://pypi.org/pypi/{name}/{version}/json")
        .raise_for_status()
        .content
    )
    metadata = json.loads(raw, object_pairs_hook=_unique)
    info, entries = metadata["info"], metadata["urls"]
    require(
        canonicalize_name(info["name"], validate=True) == name
        and info["version"] == version
        and not info.get("yanked"),
        "无法确认发布记录",
    )
    # Keep the normal binary path whenever Linux support is possible. Wheel
    # tags for non-Linux targets alone do not preclude a valid source release.
    for item in entries:
        if item["packagetype"] == "bdist_wheel":
            package, released, _, tags = parse_wheel_filename(item["filename"])
            require(
                package == name and released == Version(version), "二进制发行记录不一致"
            )
            if any(_possible_linux(t, arch) for t in tags):
                return None
    (source,) = [
        f for f in entries if f["packagetype"] == "sdist" and f.get("yanked") is False
    ]
    row = {
        "pin": pin,
        "url": source["url"],
        "filename": source["filename"],
        "size": source["size"],
        "sha256": source["digests"]["sha256"],
        "metadata_sha256": _digest(raw),
    }
    _validate(row, {pin})
    return row


def _collect(pins, first, folder, arch=None):
    with httpx.Client(
        timeout=25, follow_redirects=False, transport=httpx.HTTPTransport(retries=2)
    ) as client:
        primary = _candidate(client, first, arch)
        require(primary, "缺少明确的纯源码依赖")

        # Predict other source-only pins in the same manifest. An unrelated
        # unavailable release stays on the normal binary path and may still fail.
        def related(pin):
            try:
                return _candidate(client, pin, arch)
            except FAILURES:
                return None

        rows = [primary]
        with ThreadPoolExecutor(max_workers=5) as pool:
            rows.extend(filter(None, pool.map(related, sorted(pins - {first}))))
        for row in rows:
            digest = hashlib.sha256()
            size = 0
            with (
                client.stream("GET", row["url"]) as response,
                (folder / row["filename"]).open("xb") as out,
            ):
                response.raise_for_status()
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    require(size <= row["size"], "源码包长度超出声明")
                    digest.update(chunk)
                    out.write(chunk)
            require(
                size == row["size"] and digest.hexdigest() == row["sha256"],
                "源码包与 PyPI 摘要不符",
            )
        return rows


def _header(recipe, record=()):
    base, _, rest = (
        (ROOT / "scripts/fusion-runner/Dockerfile.python").read_text().partition("\n")
    )
    first, _, _ = recipe.partition("\n")
    bridge = re.fullmatch(r"FROM (yz-runtime:[0-9a-f]{64})", first)
    if bridge:
        # The daemon may report a manifest digest, not the config digest in
        # the bridge tag. The registry's receipt binds both references.
        receipt = next(
            (
                r
                for r in reversed(record)
                if r.get("source") == "resolution" and r.get("stack") == "py"
            ),
            {},
        )
        require(
            receipt.get("selected") == bridge[1]
            and IMAGE.fullmatch(receipt.get("base_image", ""))
            and re.fullmatch(
                r"python:3\.\d+(?:\.\d+)?-slim", receipt.get("requested", "")
            ),
            "运行时桥缺少镜像回执",
        )
    require(
        bridge
        or first == base
        or re.fullmatch(
            r"FROM (?:(?:mirror\.gcr\.io|docker\.io)/library/)?python:3\.\d+(?:\.\d+)?-slim",
            first,
        ),
        "不支持的运行时",
    )
    trusted = first + "\n" + rest
    if recipe != trusted:
        # Only the platform's exact version guard may precede the workdir.
        from .python_package import guard

        match = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", recipe)
        require(match, "运行时检查缺失")
        spec = base64.b64decode(match[1], validate=True).decode()
        SpecifierSet(spec)
        require(guard(trusted, spec) == recipe, "运行时检查不符")
    return recipe.partition("WORKDIR /deps")[0].replace(
        first, first + " AS runtime_base", 1
    )


# Run from a clean stage with -I -S. Never import a built package or execute
# its entry points while checking identity, digest and pip's installation report.
VERIFY = r"""import email.parser, hashlib, json, pathlib, re, sys, zipfile
def norm(value):
    return re.sub(r"[-_.]+", "-", value).lower()
def need(ok):
    if not ok:
        raise ValueError("wheel binding failed")
root = pathlib.Path(__file__).resolve().parent
paths = []
for i, pin in enumerate(json.loads((root / "pins.json").read_text())):
    name, version = pin.split("==")
    w, = (root / str(i)).glob("*.whl")
    need(w.is_file() and not w.is_symlink() and re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", w.name))
    parts = w.name.split("-")
    need(norm(parts[0]) == name and parts[1] == version)
    with zipfile.ZipFile(w) as archive:
        m, = [f for f in archive.namelist() if f.endswith(".dist-info/METADATA")]
        need(m == "-".join(parts[:2]) + ".dist-info/METADATA")
        meta = email.parser.BytesParser().parsebytes(archive.read(m), headersonly=True)
        need(len(meta.get_all("Name")) == 1 and norm(meta["Name"]) == name)
        need(meta.get_all("Version") == [version])
    sha = hashlib.sha256(w.read_bytes()).hexdigest()
    paths.append(name + " @ " + w.as_uri() + "#sha256=" + sha)
    if len(sys.argv) > 1:
        rows = json.loads((root / "report.json").read_text())["install"]
        row, = [x for x in rows if norm(x["metadata"]["name"]) == name]
        url = row["download_info"]
        need(row["metadata"]["version"] == version and url["url"] == w.as_uri())
        need(url["archive_info"]["hashes"]["sha256"] == sha)
if len(sys.argv) == 1:
    (root / "forced.txt").write_text("\n".join(paths) + "\n")
"""


def _apt(packages):
    return (
        "RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources"
        " && apt-get -o Acquire::Retries=2 update && apt-get install -y --no-install-recommends "
        + packages
        + " && rm -rf /var/lib/apt/lists/*\n"
    )


def _libraries(lines):
    # Never accept apt package names or commands supplied by a checkout.
    # https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#debian-11
    names = {name for name, text in lines if Requirement(text).marker is None}
    libs = {}
    if {"psycopg2", "psycopg", "psycopg-c"} & names:
        libs["libpq5"] = "libpq.so.5"
    if "weasyprint" in names:
        libs.update(
            {
                "libpango-1.0-0": "libpango-1.0.so.0",
                "libpangoft2-1.0-0": "libpangoft2-1.0.so.0",
                "libharfbuzz-subset0": "libharfbuzz-subset.so.0",
            }
        )
    return libs


def _prepare(folder, header, manifest, lines, proof):
    pins = [row["pin"] for row in proof["archives"]]
    built = {p.split("==")[0] for p in pins}
    binaries = [line for name, line in lines if name not in built]
    (folder / "requirements.txt").write_bytes(manifest)
    (folder / "binary.txt").write_text("\n".join(binaries) + "\n")
    (folder / "pins.json").write_text(json.dumps(pins))
    (folder / "verify.py").write_text(VERIFY)
    libs = _libraries(lines)
    need_pg = "libpq5" in libs
    doc = header
    if need_pg:
        doc += _apt("libpq5")
    doc += "FROM runtime_base AS compiler\n"
    doc += _apt("build-essential" + (" libpq-dev" if need_pg else ""))
    doc += """RUN python -I -m pip install --only-binary=:all: --disable-pip-version-check --no-cache-dir setuptools==80.9.0 wheel==0.45.1 packaging==25.0
ENV HOME=/tmp
USER 65534:65534
"""
    for i, row in enumerate(proof["archives"]):
        filename = row["filename"]
        doc += f"""FROM compiler AS wheel{i}
COPY --chmod=0444 {filename} /tmp/{filename}
RUN --network=none python -I -m pip wheel --disable-pip-version-check --no-index --no-deps --no-cache-dir --no-build-isolation --wheel-dir=/tmp/built /tmp/{filename}
"""
    # No source material enters the connected download stage. Every package
    # must still resolve against the original manifest in the offline stage.
    doc += """FROM runtime_base AS binaries
COPY binary.txt /tmp/binary.txt
RUN mkdir /downloads && (python -I -m pip download --only-binary=:all: --disable-pip-version-check --no-cache-dir --dest=/downloads -r /tmp/binary.txt || (rm -rf /downloads/* && python -I -m pip download --only-binary=:all: --disable-pip-version-check --no-cache-dir --no-deps --dest=/downloads -r /tmp/binary.txt))
FROM runtime_base
"""
    runtime_only = sorted(set(libs) - {"libpq5"})
    if runtime_only:
        doc += _apt(" ".join(runtime_only))
    doc += """WORKDIR /deps
COPY requirements.txt ./
COPY verify.py pins.json /verified/
COPY --from=binaries /downloads/ /downloads/
"""
    for i in range(len(pins)):
        doc += f"COPY --from=wheel{i} /tmp/built/*.whl /verified/{i}/\n"
    links = " ".join(f"--find-links=/verified/{i}" for i in range(len(pins)))
    doc += f"""RUN --network=none python -I -S /verified/verify.py
RUN --network=none python -I -m pip install --disable-pip-version-check --no-cache-dir --no-index --only-binary=:all: --find-links=/downloads {links} --report /verified/report.json -r requirements.txt -r /verified/forced.txt
RUN --network=none python -I -S /verified/verify.py installed && rm -rf /verified /downloads
ENV PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
RUN --network=none python -I -m pip check
"""
    if libs:
        checks = "; ".join(f'ctypes.CDLL("{name}")' for name in libs.values())
        doc += f"RUN --network=none python -I -S -c 'import ctypes; {checks}'\n"
    payload = base64.b64encode(json.dumps(proof, sort_keys=True).encode()).decode()
    doc += f'LABEL {LABEL}="{payload}"\n'
    (folder / "Dockerfile").write_text(doc)
    return _digest(doc.encode())


def _inspect(image):
    require(IMAGE.fullmatch(image), "镜像未绑定")
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .Config}}", image],
        capture_output=True,
        check=True,
        timeout=30,
    )
    config = json.loads(result.stdout, object_pairs_hook=_unique)
    # Docker may omit Labels entirely for ordinary, unlabelled images.
    labels = config.get("Labels")
    if labels is None:
        labels = {}
    require(isinstance(labels, dict), "镜像标记无效")
    if LABEL not in labels:
        require(
            not any(k.startswith("io.yanzhen.python-wheels") for k in labels),
            "不支持的缓存版本",
        )
        return None
    require(config.get("User") == "65534:65534", "运行身份不符")
    proof = json.loads(
        base64.b64decode(labels[LABEL], validate=True), object_pairs_hook=_unique
    )
    require(
        isinstance(proof, dict)
        and set(proof) <= {"manifest_sha256", "profile", "archives", "libraries"},
        "源码编译回执不明确",
    )
    return proof


def verify_cached(*, image, record, files, profile):
    """Validate recovery labels on the immutable image, leaving ordinary images alone."""
    try:
        proof = _inspect(image)
        if proof is None:
            return True
        manifest, lines, pins = _manifest(files, profile)
        require(proof.get("libraries", {}) == _libraries(lines), "镜像动态库证明不符")
        require(
            proof["profile"] == profile
            and proof["manifest_sha256"] == _digest(manifest),
            "镜像与清单不符",
        )
        rows = proof["archives"]
        require(
            isinstance(rows, list)
            and rows
            and len({r["pin"] for r in rows}) == len(rows),
            "镜像缺少来源",
        )
        for row in rows:
            _validate(row, pins)
        record.append(
            {
                "stack": "py",
                "source": "cached-wheel",
                "state": "verified",
                "image": image,
                "profile": profile,
                "manifest_sha256": _digest(manifest),
                "archives": rows,
                "libraries": _libraries(lines),
            }
        )
        return True
    except FAILURES:
        record.append(
            {
                "stack": "py",
                "source": "cached-wheel",
                "state": "blocked",
                "profile": profile,
            }
        )
        return False


def _build(command, folder, proof, step):
    step["phase"] = "compile"
    iid = folder.parent / "iid"
    build = subprocess.run(
        [*command[:-3], "--iidfile", str(iid), str(folder)],
        timeout=1200,
        capture_output=True,
        check=False,
    )
    step.update(diagnostic_sha256=_digest(build.stderr), exit_code=build.returncode)
    if build.returncode:
        from .runtime import diagnostic

        # Keep the platform category, never untrusted command output.
        step["diagnostic"] = diagnostic(build.stderr).split(" ", 1)[0]
        raise ValueError("编译阶段未通过")
    step["phase"] = "readback"
    image = iid.read_text().strip()
    require(IMAGE.fullmatch(image) and _inspect(image) == proof, "未读回构建证明")
    step["phase"] = "publish"
    tag = command[-2]
    subprocess.run(
        ["docker", "image", "tag", image, tag],
        timeout=30,
        check=True,
        capture_output=True,
    )
    inspect = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
        timeout=30,
        check=True,
        capture_output=True,
    )
    require(inspect.stdout.decode().strip() == image, "镜像标识不符")
    step["phase"] = "complete"
    return image


def _has_lock(root):
    # Do not let a sibling language in a monorepo suppress Python. Preserve
    # every Python lock and any file whose ownership is unknown.
    foreign = {
        "yarn.lock",
        "composer.lock",
        "bun.lock",
        "Cargo.lock",
        "Gemfile.lock",
        "mix.lock",
    }
    return any(
        (p.name.endswith(".lock") and p.name not in foreign)
        or (p.name.startswith("pylock") and p.suffix == ".toml")
        for p in Path(root).iterdir()
    )


def recover(*, root, reason, files, recipe, command, record, profile):
    """Attempt a clean isolated rebuild. False leaves the original lock fallback intact."""
    try:
        manifest, lines, pins = _manifest(files, profile)
        first = _pin(reason)
        if first not in pins or _has_lock(root):
            return False
        require(
            command[:2] == ["docker", "build"]
            and command[2:-4]
            in ([], ["--platform=linux/arm64"], ["--platform=linux/amd64"])
            and command[-4:-2] == ["--pull=false", "-t"]
            and re.fullmatch("yz-deps:py-[a-f0-9]{12}", command[-2]),
            "未知构建命令",
        )
        tmp = Path(command[-1])
        require(
            tmp.is_absolute()
            and not any(
                p.is_symlink()
                for p in (tmp, tmp / "Dockerfile", tmp / "requirements.txt")
            )
            and (tmp / "Dockerfile").read_bytes() == recipe.encode()
            and (tmp / "requirements.txt").read_bytes() == manifest,
            "输入与原构建不符",
        )
        header = _header(recipe, record)
    except (ImportError, *FAILURES):
        return False
    step = {
        "stack": "py",
        "source": "offline-source-wheels",
        "state": "blocked",
        "profile": profile,
        "manifest_sha256": _digest(manifest),
        "trigger": first,
        "network_during_build": "none",
        "phase": "acquire",
    }
    record.append(step)
    try:
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "context"
            folder.mkdir()
            arch = command[2].split("/")[-1] if command[2:-4] else None
            step["target_architecture"] = arch
            rows = _collect(pins, first, folder, arch)
            step["archives"] = rows
            proof = {
                "profile": profile,
                "manifest_sha256": step["manifest_sha256"],
                "archives": rows,
                "libraries": _libraries(lines),
            }
            step["libraries"] = proof["libraries"]
            step["recipe_sha256"] = _prepare(folder, header, manifest, lines, proof)
            image = _build(command, folder, proof, step)
            step.update(state="verified", image=image)
            return True
    except FAILURES as exc:
        step.update(failure=type(exc).__name__)
        return False
