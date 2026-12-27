"""Choose an isolated interpreter from deployment evidence. Never execute repository Dockerfiles."""

import hashlib
import json
import re
import subprocess

from ..settings import ROOT
from ..verifyagent.schema import digest
from . import sandbox
from .formats import require

TOOLCHAIN = "Dockerfile.composer-glibc"
EXTRAS = frozenset("ldap soap sockets gmp pcntl xsl".split())


def contract(root, series):
    """Use only a single literal PHP stage or apt package set, of matching version."""
    docker = root / "Dockerfile"
    if series not in {"83", "84", "85"} or docker.is_symlink() or not docker.is_file():
        return None
    raw = docker.read_bytes()
    content = raw.decode("utf-8", errors="replace")
    if re.search(r"(?im)^\s*#\s*escape\s*=|<<", content):
        return None
    clean = "\n".join(
        x for x in content.splitlines() if x.strip() and not x.lstrip().startswith("#")
    )
    lines = re.sub(r"\\[ \t]*\n", " ", clean).splitlines()
    stages = [i for i, line in enumerate(lines) if re.match(r"(?i)^\s*from\s+", line)]
    if len(stages) != 1:
        return None
    first = stages[0]
    version = series[0] + "." + series[1]
    image = re.fullmatch(
        r"\s*FROM\s+((?:ubuntu|debian|php):[a-z0-9._-]+)(?:@sha256:[a-f0-9]{64})?(?:\s+AS\s+[\w-]+)?\s*",
        lines[first],
    )
    if not image:
        return None
    name = image[1]
    if name.startswith("php:") and not re.fullmatch(
        r"php:"
        + re.escape(version)
        + r"(?:\.\d+)?(?:-(?:cli|fpm|apache))?-(?:bookworm|trixie|bullseye)",
        name,
    ):
        return None
    declarations = [
        x.strip()
        for x in lines[first + 1 :]
        if re.match(r"(?i)^\s*(?:arg|env)\s+PHP_VERSION\b", x)
    ]
    if declarations and declarations != ["ARG PHP_VERSION=" + version]:
        return None
    packages = set()
    for line in lines[first + 1 :]:
        if not re.match(r"(?i)^\s*run\s+", line):
            continue
        body = re.sub(r"(?i)^\s*run\s+", "", line)
        for cmd in re.split(r"&&|;|\|\|", body):
            apt = re.fullmatch(
                r"\s*apt(?:-get)?(?:\s+-[a-zA-Z-]+)*\s+install\s+([^\n#|<>\x60]+)",
                cmd.split("#", 1)[0],
            )
            if not apt:
                continue
            args = apt[1]
            if declarations:
                args = args.replace("${PHP_VERSION}", version)
            for arg in args.split():
                match = re.fullmatch(r"php(8\.\d+)-([a-z0-9_]+)", arg.strip('"'))
                if match:
                    if match[1] != version:
                        return None
                    packages.add(match[2])
    if not (name.startswith("php:") or packages):
        return None
    return dict(
        protocol=1,
        inputs={"Dockerfile": hashlib.sha256(raw).hexdigest()},
        stage=name,
        packages=sorted(packages),
        series=series,
    )


def supplement(root, profile, names):
    if not profile:
        return []
    optional = json.loads((root / "composer.json").read_bytes()).get("suggest")
    if not isinstance(optional, dict):
        return []
    return sorted(
        x for x in profile["packages"] if x in names and "ext-" + x in optional
    )


def glibc(root, profile, event, required, composer_tag):
    """Missing tools may not prevent the default isolated interpreter from working."""
    from .composer import NATIVE_EXTENSIONS

    if not profile:
        return None
    series = profile["series"]
    tag = f"php:{series[0]}.{series[1]}-cli-bookworm"
    evidence = dict(
        **profile,
        state="unavailable",
        provider=tag,
        distribution="debian",
        libc="glibc",
        optional=supplement(root, profile, NATIVE_EXTENSIONS),
    )
    event["platform_trial"] = evidence
    try:
        require(
            set(key[4:] for key in required) | set(evidence["optional"]) <= EXTRAS,
            "扩展超出已知工具链",
        )
        base, ref = sandbox.obtain(tag, ["mirror.gcr.io/library/" + tag])
        spec = (ROOT / "scripts" / "fusion-runner" / TOOLCHAIN).read_bytes()
        recipe = hashlib.sha256(spec).hexdigest()
        key = digest([event["base"], base, recipe])
        destination = "yz-deps:php-glibc-" + key[:20]
        evidence.update(php=base, recipe=recipe, manifest=key)
        require(
            sandbox.local(ref) == base and sandbox.local(composer_tag) == event["base"],
            "镜像标签已变化",
        )
        ident = sandbox.local(destination)
        if not ident:
            task = subprocess.run(
                [
                    "docker",
                    "build",
                    "--pull=false",
                    "--progress=plain",
                    "--build-arg",
                    "COMPOSER=" + composer_tag,
                    "--build-arg",
                    "PHP=" + ref,
                    "-t",
                    destination,
                    "-",
                ],
                input=spec,
                capture_output=True,
                timeout=900,
            )
            if task.returncode:
                evidence["diagnostic_sha256"] = hashlib.sha256(task.stderr).hexdigest()
                raise ValueError("工具链构建失败")
            ident = sandbox.local(destination)
        require(
            ident
            and sandbox.local(ref) == base
            and sandbox.local(composer_tag) == event["base"],
            "镜像来源已变化",
        )
        evidence.update(state="ready", image=ident)
        return ident, destination
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        evidence["reason"] = "兼容工具链不可用，沿用默认运行时 " + type(exc).__name__
        return None
