"""Make build-generated version metadata available without editing a checkout."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import PurePosixPath

from . import python_package
from .formats import require


def declared(root):
    try:
        hooks = (
            python_package.metadata(root)
            .get("tool", {})
            .get("hatch", {})
            .get("build", {})
            .get("hooks", {})
        )
        key = hooks.get("version", {}).get("path")
    except (AttributeError, ValueError, OSError):
        return
    if not isinstance(key, str) or not re.fullmatch(
        r"(?:[a-zA-Z_]\w*/)+_?version\.py", key
    ):
        return
    path = root / key
    if (
        path.exists()
        or path.is_symlink()
        or not path.parent.is_dir()
        or not path.resolve().is_relative_to(root.resolve())
    ):
        return
    return key


def literal(text):
    body = ast.parse(text).body
    names = set()
    for stmt in body:
        require(
            isinstance(stmt, ast.Assign)
            and stmt.targets
            and all(
                isinstance(target, ast.Name)
                and target.id in {"__version__", "version", "VERSION"}
                and target.id not in names
                for target in stmt.targets
            )
            and len({target.id for target in stmt.targets}) == len(stmt.targets)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
            and bool(re.fullmatch(r"[a-zA-Z0-9.+!_-]+", stmt.value.value)),
            "版本产物包含非版本内容",
        )
        names.update(target.id for target in stmt.targets)
    require(names, "版本产物为空")


def generate(root, image, source):
    from ..verifyagent.source_runner import LIMITS, docker, removable_container
    from .harness_snapshot import mount

    path = declared(root)
    if not path:
        return
    parts = PurePosixPath(path).with_suffix("").parts
    if parts[0] == "src":
        parts = parts[1:]
    module = ".".join(parts)
    filename = "/tmp/installed/" + "/".join(parts) + ".py"
    limits = [
        arg.replace("384m", "1024m").replace("size=128m", "size=768m") for arg in LIMITS
    ]
    with removable_container() as name:
        docker(
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            "--network=none",
            *limits,
            "--mount",
            mount(source),
            "--entrypoint",
            "/bin/sleep",
            image,
            "160",
        )
        docker(
            "exec",
            name,
            "sh",
            "-ec",
            "cp -R /tmp/project /tmp/buildsrc; cd /tmp/buildsrc; python -I -m pip install --disable-pip-version-check --no-cache-dir --no-index --no-build-isolation --no-deps --target=/tmp/installed .",
            timeout=110,
        )
        data = docker(
            "exec", name, "head", "-c", "8193", filename, capture=True, timeout=10
        ).stdout
    require(0 < len(data) <= 8192, "版本产物格式异常")
    text = data.decode("utf-8")
    literal(text)
    return dict(
        path=path,
        module=module,
        text=text,
        sha256=hashlib.sha256(data).hexdigest(),
        image=image,
    )
