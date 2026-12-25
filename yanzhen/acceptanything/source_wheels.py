"""Recover pinned Python distributions that publish only a source archive.

Never import a target or evaluate its build scripts on the host. The only online
steps fetch an exact PyPI distribution and the platform's build toolchain.
"""

import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .formats import require


def _metadata(name, version):
    with httpx.Client(timeout=15, follow_redirects=False) as client:
        result = client.get(
            f"https://pypi.org/pypi/{name}/{version}/json"
        ).raise_for_status()
        return result.json()["info"], hashlib.sha256(result.content).hexdigest()


def authority(manifest, pin):
    """An exact dependency edge must be activated by a declared extra on the target."""
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]*==[0-9][\w.+-]*", pin):
        return None
    name, version = pin.split("==")
    requirements = [
        Requirement(line) for line in manifest.decode().splitlines() if line.strip()
    ]
    if any(str(r) == pin for r in requirements):
        return {}
    for parent in requirements:
        if (
            not parent.extras
            or parent.url
            or parent.marker
            or len(parent.specifier) != 1
        ):
            continue
        spec = next(iter(parent.specifier))
        if spec.operator != "==" or not re.fullmatch(r"[0-9][\w.+-]*", spec.version):
            continue
        try:
            info, sha = _metadata(parent.name, spec.version)
            if (
                canonicalize_name(info["name"]) != canonicalize_name(parent.name)
                or info["version"] != spec.version
            ):
                continue
            for value in info.get("requires_dist") or []:
                child = Requirement(value)
                if (
                    child.url
                    or child.extras
                    or canonicalize_name(child.name) != canonicalize_name(name)
                    or str(child.specifier) != "==" + version
                    or not child.marker
                ):
                    continue
                marker = str(child.marker)
                if "extra" not in marker or re.search(
                    r"\b(?:os_name|sys_platform|platform_\w+|python_\w+)\b", marker
                ):
                    continue
                for extra in sorted(parent.extras):
                    if child.marker.evaluate(
                        {"extra": extra, "implementation_name": "cpython"}
                    ) and not child.marker.evaluate(
                        {"extra": "", "implementation_name": "cpython"}
                    ):
                        return dict(
                            parent=str(parent),
                            extra=extra,
                            metadata_sha256=sha,
                            edge=str(child),
                        )
        except (httpx.HTTPError, TypeError, ValueError, KeyError):
            continue
    return None


def missing(root, observations):
    from .environments import django_deps

    if (root / "uv.lock").exists():
        return []
    manifest = django_deps(root, runtime=True)
    choices = {}
    for row in observations:
        match = re.fullmatch(
            r"(?:框架构建未完成 )?缺少可安装发行包 ([A-Za-z0-9][\w.-]*==[0-9][\w.+-]*)",
            row.get("reason", ""),
        )
        if match and (proof := authority(manifest, match[1])) is not None:
            pin = match[1]
            choices[pin] = {
                "kind": "source_wheel",
                **proof,
                "requirement": pin,
                "manifest": hashlib.sha256(manifest).hexdigest(),
            }
    return list(choices.values())


def select(metadata, pin):
    name, version = pin.split("==")
    info = metadata["info"]
    require(
        canonicalize_name(info["name"]) == canonicalize_name(name)
        and info["version"] == version,
        "源包名称或版本不一致",
    )
    items = metadata["urls"]
    archives = [f for f in items if f["packagetype"] == "sdist" and not f.get("yanked")]
    require(len(archives) == 1 and len(items) == 1, "不是唯一的纯源码发布")
    file = archives[0]
    url = urlsplit(file["url"])
    filename = file["filename"]
    require(
        url.scheme == "https"
        and url.netloc == "files.pythonhosted.org"
        and not url.query
        and not url.fragment
        and url.path.startswith("/packages/")
        and Path(url.path).name == filename
        and re.fullmatch(r"[\w.+-]+\.(?:tar\.gz|zip)", filename)
        and re.fullmatch("[0-9a-f]{64}", file["digests"]["sha256"]),
        "发布源或摘要不符",
    )
    return file


def archive(files, pin, record):
    proof = authority(files["requirements.txt"], pin)
    require(proof is not None, "未声明的依赖")
    name, version = pin.split("==")
    with httpx.Client(
        timeout=45, follow_redirects=False, transport=httpx.HTTPTransport(retries=3)
    ) as client:
        data = (
            client.get(f"https://pypi.org/pypi/{name}/{version}/json")
            .raise_for_status()
            .json()
        )
        file = select(data, pin)
        raw = client.get(file["url"]).raise_for_status().content
    checksum = hashlib.sha256(raw).hexdigest()
    require(
        len(raw) == file["size"] and checksum == file["digests"]["sha256"],
        "源包摘要校验失败",
    )
    record.append(
        {
            "stack": "django",
            "source": "pypi-sdist",
            **proof,
            "filename": file["filename"],
            "sha256": checksum,
            "pin": pin,
            "network": "none during build",
        }
    )
    return raw, file["filename"]


def prepare(files, recipe, pins, record):
    header = recipe.splitlines()[0]
    prefix = (
        header
        + b""" AS isolated_wheel
RUN python -m pip install --only-binary=:all: --disable-pip-version-check setuptools==80.9.0 wheel==0.45.1
USER 65534:65534
ENV HOME=/tmp
"""
    )
    if any(
        re.match(rb"(?i)psycopg(?:2)?(?:\[|[=~<>])", x)
        for x in files["requirements.txt"].splitlines()
    ):
        # The compiler and PostgreSQL headers never enter the runtime image.
        prefix = prefix.replace(
            b"USER 65534:65534",
            b"""RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::Retries=2 update && apt-get install -y --no-install-recommends build-essential libpq-dev && rm -rf /var/lib/apt/lists/*
USER 65534:65534""",
        )
    for i, pin in enumerate(pins):
        raw, filename = archive(files, pin, record)
        name = f"release{i}" + (".zip" if filename.endswith(".zip") else ".tar.gz")
        files[name] = raw
        prefix += f"""COPY {name} /tmp/{name}
RUN --network=none python -m pip wheel --disable-pip-version-check --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir=/tmp/wheels /tmp/{name}
""".encode()
    needle = b"RUN python -m pip install --only-binary=:all:"
    require(recipe.count(needle) == 1, "不支持的运行时镜像")
    return prefix + recipe.replace(
        needle,
        b"COPY --from=isolated_wheel /tmp/wheels/*.whl /wheels/\n"
        + needle
        + b" --find-links=/wheels",
    )


def resolve_image(root, record, option, builds):
    """Continue a model-selected build only on new pins from the same manifest."""
    from .environments import framework_image

    pins = []
    while True:
        cursor = len(record)
        pins.append(option["requirement"])
        step = {
            "requirement": pins[-1],
            "manifest": option["manifest"],
            "start": cursor,
            "state": "blocked",
        }
        builds.append(step)
        try:
            image = framework_image(
                root, "django", record, runtime=True, pin=pins.copy()
            )
        except ValueError:
            step["end"] = len(record)
            candidates = missing(root, record[cursor:])
            if (
                len(candidates) != 1
                or candidates[0]["requirement"] in pins
                or candidates[0]["manifest"] != option["manifest"]
            ):
                raise
            step["state"] = "next"
            option = candidates[0]
        else:
            step.update(state="ready", image=image, end=len(record))
            return image
