"""Bounded HTTPS Git transport; repository code never runs during acquisition.

Each request gets its own detached checkout. Plans freeze the resolved commit;
execution never fetches a branch again. Credentials stay in the server environment.
"""

import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import getproxies
import uuid

from .formats import require
from ..verifyagent.projects import directory_files

GIT = shutil.which("git") or "git"


def transfer_timeout():
    try:
        value = float(os.environ.get("ACCEPTANCE_GIT_TRANSFER_TIMEOUT_SECONDS", "1800"))
    except ValueError:
        raise ValueError("Git传输超时配置需为正数") from None
    require(math.isfinite(value) and value > 0, "Git传输超时配置需为有限正数")
    return value


def address(value):
    require(isinstance(value, str) and len(value) <= 2048, "仓库地址无效")
    u = urlsplit(value.strip())
    require(
        u.scheme == "https"
        and u.hostname in {"github.com", "gitlab.com"}
        and u.netloc == u.hostname
        and not u.query
        and not u.fragment,
        "仅支持 github.com、gitlab.com 的 HTTPS 仓库地址；地址不能包含凭据、端口或查询参数",
    )
    path = u.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = path.lstrip("/").split("/")
    require(
        len(parts) >= 2
        and (u.hostname == "gitlab.com" or len(parts) == 2)
        and all(
            re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", p) and p not in {".", ".."}
            for p in parts
        )
        and path == "/" + "/".join(parts)
        and "-/tree" not in path,
        "请输入仓库根地址，分支或提交请在单独字段选择",
    )
    return dict(
        url="https://" + u.hostname + path + ".git",
        provider="github" if u.hostname == "github.com" else "gitlab",
        name=parts[-1],
    )


def reference(kind, value):
    value = value.strip()
    require(kind in {"branch", "commit"}, "请选择分支或提交")
    if kind == "commit":
        require(re.fullmatch(r"[a-fA-F0-9]{40}", value), "提交需要完整的40位 SHA")
        return value.lower()
    require(
        not value
        or (
            len(value) <= 200
            and not value.startswith(("-", "/", "."))
            and not value.endswith(("/", ".", ".lock"))
            and not any(x in value for x in ("..", "@{", "//"))
            and not re.search(r"[\s~^:?*\[\\\x00-\x1f\x7f]", value)
            and all(
                not p.startswith(".") and not p.endswith(".lock")
                for p in value.split("/")
            )
        ),
        "分支名称无效",
    )
    return value


class TransportInterrupted(ValueError):
    pass


def git(args, *, cwd=None, provider=None, timeout=90):
    deadline = time.monotonic() + timeout
    for attempt in range(3):
        require(deadline > time.monotonic(), "远程仓库操作超时")
        try:
            return _git(
                args, cwd=cwd, provider=provider, timeout=deadline - time.monotonic()
            )
        except TransportInterrupted:
            if attempt == 2:
                raise
            time.sleep(0.5 * (2**attempt))


def _git(args, *, cwd=None, provider=None, timeout=90, binary=False, object_ids=None):
    # Disable system/user URL rewriting, helpers, hooks, LFS smudge and prompts.
    # Fixed askpass reads only the matching server-side token, never URL input.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1",
        LC_ALL="C",
    )
    # libcurl Git does not inherit macOS System Settings proxies by itself.
    # Honor the same operator-owned proxy Python uses; never accept one from input.
    proxy = getproxies().get("https")
    if proxy:
        env.setdefault("https_proxy", proxy)
    token = (
        os.environ.get(
            "ACCEPTANCE_GITHUB_TOKEN"
            if provider == "github"
            else "ACCEPTANCE_GITLAB_TOKEN",
            "",
        )
        if provider
        else ""
    )
    command = [
        GIT,
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
    ]
    with tempfile.TemporaryDirectory(prefix="acceptance-git-") as temp:
        if token:
            ask = Path(temp) / "askpass.py"
            ask.write_text(
                '#!/usr/bin/env python3\nimport os,sys\nprint("oauth2" if "Username" in sys.argv[1] else os.environ["ACCEPTANCE_TRANSPORT_TOKEN"])\n'
            )
            ask.chmod(0o700)
            env.update(GIT_ASKPASS=str(ask), ACCEPTANCE_TRANSPORT_TOKEN=token)
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            if object_ids is not None:
                require(
                    args == ["cat-file", "--batch"]
                    and all(re.fullmatch(rb"[0-9a-f]{40}", k) for k in object_ids),
                    "Git 对象请求不合法",
                )
                incoming = tempfile.TemporaryFile()
                try:
                    for key in object_ids:
                        incoming.write(key + b"\n")
                    incoming.seek(0)
                    return _process(
                        command, args, cwd, env, incoming, out, err, timeout, binary
                    )
                finally:
                    incoming.close()
            return _process(
                command, args, cwd, env, subprocess.DEVNULL, out, err, timeout, binary
            )


def _process(command, args, cwd, env, incoming, out, err, timeout, binary):
    process = subprocess.Popen(
        command + list(args),
        cwd=cwd,
        env=env,
        stdin=incoming,
        stdout=out,
        stderr=err,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            require(
                time.monotonic() < deadline,
                "远程仓库操作超时，请检查网络或凭据",
            )
            time.sleep(0.05)
        out.seek(0)
        data = out.read()
        if process.returncode and args[0] in {"ls-remote", "fetch"}:
            err.seek(0)
            lower = err.read(8192).lower()
            if any(
                key in lower
                for key in (
                    b"connection reset",
                    b"ssl_error_syscall",
                    b"early eof",
                    b"failed to connect",
                    b"could not resolve host",
                    b"timed out",
                    b"error: 502",
                    b"error: 503",
                    b"error: 504",
                    b"unexpected disconnect",
                    b"stream was not closed cleanly",
                )
            ):
                raise TransportInterrupted("Git 传输中断，未取得完整源码")
        # Do not reflect upstream diagnostic bodies, which may contain secrets.
        require(
            process.returncode == 0,
            "Git操作失败：仓库/分支/提交不存在，或网络、权限不可用；未执行验收",
        )
        return data if binary else data.decode("utf-8", errors="strict").strip()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def refs(url, *, anonymous=False):
    target = address(url)
    raw = git(
        ["ls-remote", "--symref", target["url"], "HEAD", "refs/heads/*"],
        provider=None if anonymous else target["provider"],
    )
    branches = []
    default = None
    for line in raw.splitlines():
        if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD"):
            default = line.split("\t")[0][len("ref: refs/heads/") :]
        elif "\trefs/heads/" in line:
            commit, branch = line.split("\trefs/heads/", 1)
            if re.fullmatch("[a-f0-9]{40}", commit):
                branches.append(dict(name=branch, commit=commit))
    require(branches and default, "远程仓库为空或默认分支不可读取")
    return dict(**target, default_branch=default, branches=branches, truncated=False)


def checkout(directory, url, kind, ref, *, anonymous=False, revision=None):
    target = address(url)
    ref = reference(kind, ref)
    transfer_seconds = transfer_timeout()
    if kind == "branch":
        advertised = (
            refs(target["url"], anonymous=True) if anonymous else refs(target["url"])
        )
        ref = ref or advertised["default_branch"]
        # Resolve first, then fetch precisely that SHA; branch movement cannot change intent.
        match = next((b for b in advertised["branches"] if b["name"] == ref), None)
        if match is None:
            rows = git(
                ["ls-remote", "--heads", target["url"], "refs/heads/" + ref],
                provider=None if anonymous else target["provider"],
            ).splitlines()
            match = next(
                (
                    dict(commit=row.split("\t")[0])
                    for row in rows
                    if row.endswith("\trefs/heads/" + ref)
                ),
                None,
            )
        require(match is not None, "所选分支不存在")
        commit = match["commit"]
    else:
        commit = ref
    base = directory.resolve() / "remote-sources" / ("src-" + uuid.uuid4().hex[:16])
    base.mkdir(parents=True)
    root = base / "repository"
    try:
        git(["init", "--quiet", "--template=", str(root)])
        git(["remote", "add", "origin", target["url"]], cwd=root)
        git(
            ["fetch", "--quiet", "--depth=1", "--no-tags", "origin", commit],
            cwd=root,
            provider=None if anonymous else target["provider"],
            timeout=transfer_seconds,
        )
        resolved = git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"], cwd=root)
        require(resolved == commit, "远程提交解析不一致")
        # Inspect the index before checkout; never create escaping symlinks or submodules.
        tree = git(["ls-tree", "-rz", commit], cwd=root)
        require(
            all(
                row.startswith(("100644 ", "100755 ", "120000 ", "160000 "))
                for row in tree.split("\0")
                if row
            ),
            "Git 树包含无法识别的对象类型",
        )
        git(
            ["checkout", "--quiet", "--detach", commit],
            cwd=root,
            timeout=transfer_seconds,
        )
        files = directory_files(str(root), allowed_roots=[root], bounded=False)
        require(
            not any(
                raw.startswith(b"version https://git-lfs.github.com/spec/v1")
                for raw in files.values()
            ),
            "此仓库包含未下载的 LFS 对象",
        )
        from .restoration import inventory

        inputs = inventory(root, tree, files, anonymous)
        if anonymous and revision is not None:
            try:
                # git show -s also traverses all subtrees of a shallow commit.
                # Batch just the directory objects, without any file payload.
                dirs = _git(["ls-tree", "-rdz", commit], cwd=root, binary=True)
                tree_ids = sorted(
                    {
                        row.split(b"\t", 1)[0][12:]
                        for row in dirs.split(b"\0")
                        if row.startswith(b"040000 tree ")
                    }
                )
                revision.extend(
                    (
                        _git(["cat-file", "commit", commit], cwd=root, binary=True),
                        _git(
                            ["cat-file", "tree", commit + "^{tree}"],
                            cwd=root,
                            binary=True,
                        ),
                        _git(
                            ["cat-file", "--batch"],
                            cwd=root,
                            object_ids=tree_ids,
                            binary=True,
                        ),
                    )
                )
            except (ValueError, OSError):
                pass  # Optional version metadata must not prevent intake.
        if not revision or len(revision)<3:
            # Retain omissions unless commit and complete directory objects are available.
            inputs.pop("internal_links",None)
        return files, dict(
            inputs=inputs,
            anonymous=anonymous,
            committed_at=int(git(["show", "-s", "--format=%ct", commit], cwd=root)),
            repository=target["url"],
            provider=target["provider"],
            commit=commit,
            requested_ref=ref,
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)
