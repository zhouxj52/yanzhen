"""A short-lived, verified, read-only copy for isolated Python probes."""

import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, replace

from ..verifyagent.source_runner import LIMITS, docker, removable_container
from .formats import require


@dataclass(frozen=True)
class Volume:
    name: str
    sha256: str
    bytecode_image: str | None = None
    generated: dict | None = None


@dataclass(frozen=True)
class ProjectView:
    """Read-only host snapshot paired with an isolated, image-local build."""

    root: object
    generated: dict

    def resolve(self):
        return self.root.resolve()


def pack(root, buffer):
    entries = {}
    with tarfile.open(fileobj=buffer, mode="w|") as archive:
        for path in sorted(root.rglob("*")):
            require(not path.is_symlink(), "快照不能包含符号链接")
            if path.is_dir():
                continue
            require(path.is_file(), "快照包含特殊文件")
            relative = path.relative_to(root).as_posix()
            info = tarfile.TarInfo(relative)
            info.size = path.stat().st_size
            info.mode = 0o444
            with path.open("rb") as stream:
                entries[relative] = {
                    "size": info.size,
                    "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                }
                stream.seek(0)
                archive.addfile(info, stream)
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


VERIFY = r"""
from pathlib import Path
import json,hashlib
r=Path('/tmp/project')
items={}
for f in sorted(r.rglob('*')):
    if f.is_symlink():raise SystemExit(1)
    if f.is_dir():continue
    with f.open('rb') as s:
        h=hashlib.sha256()
        for chunk in iter(lambda:s.read(1024*1024),b''):h.update(chunk)
        items[f.relative_to(r).as_posix()]=dict(size=f.stat().st_size,sha256=h.hexdigest())
print(hashlib.sha256(json.dumps(items,sort_keys=True).encode()).hexdigest())
"""


def mount(root):
    if isinstance(root, Volume):
        require(
            root.name.startswith("yz-read-") and root.name[8:].isalnum(),
            "只读快照标识无效",
        )
        return (
            f"type=volume,source={root.name},target=/tmp/project,volume-nocopy,readonly"
        )
    return f"type=bind,source={root.resolve()},target=/tmp/project,readonly"


def populate(source, image, name):
    # No startup scripts, package installation, or project code in the staging process.
    with tempfile.TemporaryFile() as buffer, removable_container() as container:
        checksum = pack(source, buffer)
        buffer.seek(0)
        docker(
            "run",
            "--rm",
            "-d",
            "--name",
            container,
            "--network=none",
            *LIMITS,
            "--mount",
            f"type=volume,source={name},target=/tmp/project,volume-nocopy",
            "--entrypoint",
            "/bin/sleep",
            image,
            "infinity",
        )
        size = buffer.seek(0, 2)
        buffer.seek(0)
        idle = max(90, 90 + size // (1024 * 1024))
        proc = subprocess.run(
            ["docker", "cp", "-", f"{container}:/tmp/project/"],
            stdin=buffer,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=idle,
        )
        require(proc.returncode == 0, "只读快照复制失败")
        got = docker(
            "exec",
            container,
            "python",
            "-I",
            "-S",
            "-c",
            VERIFY,
            capture=True,
            timeout=idle,
        )
        require(got.stdout.strip() == checksum.encode(), "容器中的快照与批准的源码不同")
        return Volume(name, checksum)


# Compile once with exactly the interpreter used by the observations. The
# container sees no writable source or network, and never imports target code.
# Checked hashes tie each .pyc to the corresponding source (even for fixed
# archive timestamps). Files that cannot compile still fail in their own test.
PRECOMPILE = r"""
import os, py_compile, sysconfig, warnings
warnings.simplefilter('ignore')
count = 0
for tree in sorted({sysconfig.get_path("stdlib"), "/tmp/project", "/opt/vendor"}):
    for root, _, files in os.walk(tree):
        for filename in files:
            if not filename.endswith(".py"):
                continue
            path = os.path.join(root, filename)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                py_compile.compile(path, doraise=True,
                    invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
                count += 1
            except (py_compile.PyCompileError, ValueError, UnicodeError):
                continue
if not count:
    raise SystemExit(1)
"""


def _cache_name(source):
    require(re.fullmatch("yz-read-[0-9a-f]{32}", source.name), "字节码卷绑定无效")
    return "yz-bc-" + source.name[8:]


def cache_args(source, image):
    if not isinstance(source, Volume) or source.bytecode_image is None:
        return (), ""
    require(source.bytecode_image == image, "字节码缓存与运行镜像不一致")
    mount_spec = f"type=volume,source={_cache_name(source)},target=/tmp/bc,volume-nocopy,readonly"
    return ("--mount", mount_spec), " -X pycache_prefix=/tmp/bc/cache"


def _precompile(source, image):
    with removable_container() as container:
        docker(
            "run",
            "--rm",
            "-d",
            "--name",
            container,
            "--network=none",
            *LIMITS,
            "--mount",
            mount(source),
            "--mount",
            f"type=volume,source={_cache_name(source)},target=/tmp/bc,volume-nocopy",
            "--entrypoint",
            "/bin/sleep",
            image,
            "infinity",
        )
        # A newly created volume is root-owned. Grant the unprivileged compiler
        # a directory in its private cache, never in the source volume.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            node = tarfile.TarInfo("cache")
            node.type, node.mode = tarfile.DIRTYPE, 0o777
            tar.addfile(node)
        subprocess.run(
            ["docker", "cp", "-", f"{container}:/tmp/bc/"],
            input=buf.getvalue(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=25,
        )
        docker(
            "exec",
            container,
            "python",
            "-I",
            "-S",
            "-B",
            "-X",
            "pycache_prefix=/tmp/bc/cache",
            "-c",
            PRECOMPILE,
            timeout=120,
        )


@contextmanager
def _accelerate(source, image, reuse):
    # Amortize the one-time compilation. This does not change how many cases run.
    if not isinstance(source, Volume) or reuse < 96:
        yield source
        return
    name = _cache_name(source)
    created = False
    try:
        try:
            docker("volume", "create", "--label", "yanzhen=transient-readonly", name)
            created = True
            _precompile(source, image)
            source = replace(source, bytecode_image=image)
        except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError):
            # Observations still run against the verified source on cache failure.
            pass
        yield source
    finally:
        if created:
            docker("volume", "rm", name)


@contextmanager
def stage(root, image, *, reuse=0):
    name = "yz-read-" + uuid.uuid4().hex
    created = False
    try:
        try:
            docker("volume", "create", "--label", "yanzhen=transient-readonly", name)
            created = True
            source = populate(root, image, name)
        except (
            OSError,
            ValueError,
            TimeoutError,
            subprocess.TimeoutExpired,
            tarfile.TarError,
        ):
            # A failed acceleration must not replace the verified host snapshot.
            source = root
        if isinstance(source, Volume):
            from .harness_build import generate

            try:
                version = generate(root, image, source)
                if version:
                    source = replace(source, generated=version)
            except (OSError, ValueError, SyntaxError, subprocess.SubprocessError):
                source = replace(
                    source,
                    generated=dict(
                        error="声明的版本模块未能在离线构建中生成", image=image
                    ),
                )
        with _accelerate(source, image, reuse) as view:
            yield view
    finally:
        if created:
            docker("volume", "rm", name)
