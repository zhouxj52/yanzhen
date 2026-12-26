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
    if any(
        not r.marker
        and not r.url
        and not r.extras
        and canonicalize_name(r.name) == canonicalize_name(name)
        and str(r.specifier) == "==" + version
        for r in requirements
    ):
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


def missing(root, observations, *, runtime=True):
    from .environments import _django_manifest

    if (root / "uv.lock").exists():
        return []
    manifest, folder, declaration = _django_manifest(root, runtime=runtime)
    if not runtime and (
        not declaration.hashes
        or not any(
            canonicalize_name(Requirement(k).name) in ("pytest", "pytest-django")
            for k in declaration.hashes
        )
    ):
        return []
    if (folder / "uv.lock").is_file() and not declaration.hashes:
        return []
    choices = {}
    key = hashlib.sha256(manifest).hexdigest()
    profile = "runtime" if runtime else "full"
    # A high-level attempt can repeat the error without its dependency identity.
    # Do not use that duplicate to offer a different lock or a different profile.
    bound = [row for row in observations if row.get("source") == "blocked"
             and row.get("stack") == "django" and "requirement_sha256" in row]
    for row in bound or observations:
        if bound and (row["requirement_sha256"] != key or row.get("profile") != profile):
            continue
        match = re.fullmatch(
            r"(?:框架构建未完成 )?缺少可安装发行包 ([A-Za-z0-9][\w.-]*==[0-9][\w.+-]*)",
            row.get("reason", ""),
        )
        if match and (proof := authority(manifest, match[1])) is not None:
            pin = match[1]
            if declaration.hashes:
                name, version = pin.split("==")
                matches = [
                    k
                    for k in declaration.hashes
                    if Requirement(k).marker is None
                    and canonicalize_name(Requirement(k).name)
                    == canonicalize_name(name)
                    and str(Requirement(k).specifier) == "==" + version
                    and not Requirement(k).extras
                ]
                if len(matches) != 1:
                    continue
                pin = matches[0]
                proof = {"allowed_hashes": list(declaration.hashes[pin])}
            choices[pin] = {
                "kind": "source_wheel",
                **proof,
                **({"profile": "full"} if not runtime else {}),
                "requirement": pin,
                "manifest": key,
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
    rows = [
        line.split(" --hash=")
        for line in files["requirements.txt"].decode().splitlines()
    ]
    proof = authority("\n".join(row[0] for row in rows).encode(), pin)
    allowed = []
    if any(len(row) > 1 for row in rows):
        matches = [row for row in rows if row[0] == pin]
        require(len(matches) == 1 and len(matches[0]) > 1, "未找到源码包锁定摘要")
        allowed = matches[0][1:]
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
        if allowed:
            require(
                "sha256:" + file["digests"]["sha256"] in allowed,
                "源包与仓库锁定摘要不符",
            )
            proof = dict(proof, allowed_hashes=allowed)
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
    if b"--require-hashes -r requirements.txt" in recipe:
        return prefix + checked_wheels(recipe, pins)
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

    runtime = option.get("profile") != "full"
    pins = []
    while True:
        cursor = len(record)
        pins.append(option["requirement"])
        step = {
            "requirement": pins[-1],
            "manifest": option["manifest"],
            "profile": "runtime" if runtime else "full",
            "start": cursor,
            "state": "blocked",
        }
        builds.append(step)
        try:
            image = framework_image(
                root, "django", record, runtime=runtime, pin=pins.copy()
            )
        except ValueError:
            step["end"] = len(record)
            candidates = missing(root, record[cursor:], runtime=runtime)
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


def checked_wheels(recipe, pins):
    """Bind a locally built wheel to its locked source without dropping other hashes."""
    from shlex import quote

    require(
        pins
        and len(set(pins)) == len(pins)
        and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*==[0-9][A-Za-z0-9.+-]*", p)
            for p in pins
        ),
        "不明确的源码依赖",
    )
    stage = b"COPY requirements.txt ./"
    require(recipe.count(stage) == 1, "无法核对依赖安装阶段")
    # The builder is unprivileged. Re-check the filenames and digests in a
    # clean stage before allowing a wheel into the hash-checked installation.
    script = r"""import hashlib, pathlib, re, sys
def norm(s): return re.sub(r'[-_.]+','-',s).lower()
def need(b):
    if not b: raise ValueError('unbound wheel')
path=pathlib.Path('requirements.txt')
lines=path.read_text().splitlines()
wheels=list(pathlib.Path('/wheels').glob('*.whl'))
need(len(wheels)==len(sys.argv)-1)
for pin in sys.argv[1:]:
    name,ver=pin.split('==')
    i,=[i for i,l in enumerate(lines) if l.startswith(pin+' --hash=sha256:')]
    w,=[w for w in wheels if norm(w.name.split('-')[0])==norm(name)]
    need(w.is_file() and not w.is_symlink() and re.fullmatch(r'[A-Za-z0-9_.+-]+\.whl',w.name))
    need(w.name.split('-')[1]==ver)
    lines[i]=name+' @ '+w.as_uri()+' --hash=sha256:'+hashlib.sha256(w.read_bytes()).hexdigest()
path.write_text(chr(10).join(lines)+chr(10))
"""
    # Docker RUN uses a single physical line, including multi-line Python literals.
    command = (
        "RUN --network=none python -I -S -c "
        + quote("exec(" + repr(script) + ")")
        + " "
        + " ".join(quote(pin) for pin in pins)
    )
    return recipe.replace(
        stage,
        stage
        + b"\nCOPY --from=isolated_wheel /tmp/wheels/*.whl /wheels/\n"
        + command.encode(),
    )
