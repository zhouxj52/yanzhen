"""Materialize a Linux subset of uv.lock without executing repository build scripts online."""

import hashlib
import re
import tomllib
from urllib.parse import unquote

from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from .formats import require


def target_env(python, arch):
    require(arch in {"arm64", "amd64"}, "缺少受支持的目标架构")
    machine = {"arm64": "aarch64", "amd64": "x86_64"}[arch]
    return dict(
        platform_machine=machine,
        sys_platform="linux",
        os_name="posix",
        platform_system="Linux",
        platform_python_implementation="CPython",
        implementation_name="cpython",
        implementation_version=python + ".0",
        python_version=python,
        python_full_version=python + ".0",
    )


def verified_file(name, version, item, arch, python, source):
    url, digest = item["url"], item["hash"]
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", digest), "uv 归档缺少 SHA-256")
    if source:
        require(
            re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/(?:[a-f0-9]+/){3}[\w.+-]+\.tar\.gz",
                url,
            ),
            "未允许的源码归档或主机",
        )
        filename = url.split("/")[-1]
        require(
            filename.endswith("-" + version + ".tar.gz")
            and canonicalize_name(filename[: -len("-" + version + ".tar.gz")]) == name,
            "uv 归档名称不一致",
        )
    else:
        require(
            re.fullmatch(
                r"https://(?:github\.com/[\w.-]+/[\w.-]+/releases/download/[\w.%+-]+|download(?:-r2)?\.pytorch\.org/whl/cpu)/[\w.%+-]+\.whl",
                url,
            )
            and "%" not in url.replace("%2B", "").replace("%2b", "")
            and ".." not in url,
            "未允许的平台 wheel 来源",
        )
        filename = unquote(url.split("/")[-1])
        package, resolved, _, tags = parse_wheel_filename(filename)
        require(
            name == package and resolved == Version(version),
            "uv wheel 名称或版本不一致",
        )
        target = "cp" + python.replace(".", "")
        require(
            any(
                t.interpreter in (target, "py3")
                and t.abi in ("none", target, "abi3")
                and re.fullmatch("manylinux[0-9_]*_" + arch, t.platform)
                for t in tags
            ),
            "uv wheel 与目标解释器不匹配",
        )
    return dict(
        name=name,
        version=version,
        file=filename,
        sha256=digest[7:],
        url=url,
        source=source,
    )


def resolve(lock, manifest, python, arch):
    env = target_env(python, arch)
    packages = {}
    for row in tomllib.loads(lock.decode())["package"]:
        markers = row.get("resolution-markers")
        if markers and not any(Marker(x).evaluate(env) for x in markers):
            continue
        key = canonicalize_name(row["name"], validate=True)
        packages.setdefault(key, []).append(row)
    downloads = {}
    pins = {}
    for req in map(Requirement, manifest.decode().splitlines()):
        if req.marker and not req.marker.evaluate(env):
            continue
        key = canonicalize_name(req.name)
        if key not in packages:
            continue
        rows = [
            r
            for r in packages[key]
            if req.specifier.contains(r["version"], prereleases=True)
        ]
        require(len(rows) == 1, "无法唯一还原 uv 依赖 " + key)
        row = rows[0]
        version = str(Version(row["version"]))
        pins[key] = version
        source = row["source"]
        if source.get("registry", "").rstrip("/") == "https://pypi.org/simple":
            if row.get("wheels"):
                continue
            require(row.get("sdist"), "缺少已锁定的源归档 " + key)
            item = verified_file(
                key, version, row["sdist"], env["platform_machine"], python, True
            )
        else:
            candidates = [
                w
                for w in row.get("wheels", [])
                if env["platform_machine"] in w["url"]
                and (
                    "-cp" + python.replace(".", "") + "-" in w["url"]
                    or "-py3-" in w["url"]
                )
            ]
            require(len(candidates) == 1, "非默认源缺少唯一的目标 wheel " + key)
            require(
                source.get("url") == candidates[0]["url"]
                or source.get("registry", "").rstrip("/")
                == "https://download.pytorch.org/whl/cpu",
                "uv 指定来源不一致",
            )
            item = verified_file(
                key, version, candidates[0], env["platform_machine"], python, False
            )
        downloads[key] = item
    return pins, list(downloads.values())


def extend(files, root, python, arch, record, *, build_tools=()):
    """Pin declared dependencies only. A verified sdist is built as an unprivileged offline user."""
    lock = (root / "uv.lock").read_bytes()
    pins, artifacts = resolve(lock, files["requirements.txt"], python, arch)
    lines = ["%s==%s" % item for item in sorted(pins.items())]
    files["constraints.txt"] = ("\n".join(lines) + "\n").encode()
    recipe = files["Dockerfile"].decode()
    base = recipe.splitlines()[0]
    from .build_profiles import TOOLS

    require(all(v in TOOLS for v in build_tools), "不支持的额外构建工具")
    install = "RUN python -m pip install --only-binary=:all: 'setuptools<81' wheel"
    if build_tools:
        require(any(r["source"] for r in artifacts), "未声明源码分发")
        install = ("RUN python -m pip install --only-binary=:all: setuptools==80.9.0 wheel==0.45.1 "
                   + " ".join(TOOLS[v] for v in build_tools))
    stage = []
    copy = ["COPY constraints.txt ./"]
    for row in artifacts:
        name = row["file"]
        add = f"ADD --chmod=0444 --checksum=sha256:{row['sha256']} {row['url']} "
        if row["source"]:
            if not stage:
                stage = [
                    base + " AS wheels",
                    install,
                    "ENV HOME=/tmp",
                    "USER 65534:65534",
                ]
                copy.append("COPY --from=wheels /tmp/built /opt/offline/")
            stage.extend(
                [
                    add + "/tmp/" + name,
                    "RUN --network=none python -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /tmp/built /tmp/"
                    + name,
                ]
            )
        else:
            copy.append(add + "/opt/offline/" + name)
    marker = "RUN python -m pip install --only-binary=:all:"
    require(marker in recipe, "无法绑定依赖安装阶段")
    recipe = recipe.replace(
        marker,
        "\n".join(copy)
        + "\n"
        + marker
        + " -c constraints.txt"
        + (" --find-links=/opt/offline" if artifacts else ""),
        1,
    )
    recipe = recipe.replace(
        " && python -m pip check", "\nRUN --network=none python -m pip check"
    )
    if "astral-sh/uv:" in base:
        cache = hashlib.sha256(lock).hexdigest()
        recipe = recipe.replace(
            marker + " -c constraints.txt",
            "RUN --mount=type=cache,id=uv-"
            + cache
            + ",target=/root/.cache/uv,sharing=locked UV_HTTP_TIMEOUT=180 UV_HTTP_RETRIES=3 UV_LINK_MODE=copy uv pip install --no-config --only-binary=:all: --system -c constraints.txt",
        ).replace(
            " --disable-pip-version-check --no-cache-dir -r requirements.txt",
            " -r requirements.txt",
        )
    files["Dockerfile"] = ("\n".join([*stage, recipe])).encode()
    record.append(
        dict(
            stack="django",
            source="uv-direct",
            build_tools=list(build_tools),
            python=python,
            architecture=arch,
            pins=pins,
            lock_sha256=hashlib.sha256(lock).hexdigest(),
            archives=[
                {k: v for k, v in item.items() if k != "url"} for item in artifacts
            ],
        )
    )
