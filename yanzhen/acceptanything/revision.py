"""Preserve the exact detached public commit required by version-aware tests.

The temporary source copy receives a verified commit and its directory trees, never the
checkout, config, remotes, refs, hooks, indexes, additional commits or excluded blobs.
History and clean-tree checks remain unsupported.
"""

from __future__ import annotations
import hashlib
from io import BytesIO
import re
import zlib

from ..verifyagent.projects import folder
from .formats import require


def verify(payload, commit, timestamp):
    require(
        isinstance(commit, str)
        and re.fullmatch("[0-9a-f]{40}", commit)
        and type(timestamp) is int,
        "提交绑定缺失",
    )
    header = b"commit " + str(len(payload)).encode("ascii") + b"\0"
    value = hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()
    meta = payload.partition(b"\n\n")[0]
    markers = re.findall(rb"(?m)^committer [^\n]* (\d+) [+-]\d{4}$", meta)
    require(
        value == commit
        and re.match(rb"tree [0-9a-f]{40}\n", meta)
        and markers == [str(timestamp).encode("ascii")],
        "提交对象与快照不一致",
    )
    return dict(
        kind="detached-commit",
        commit=commit,
        committed_at=timestamp,
        sha256=hashlib.sha256(payload).hexdigest(),
        history=False,
        tree=False,
    )


def tree_id(payload, tree):
    identity = hashlib.sha1(
        b"tree " + str(len(tree)).encode("ascii") + b"\0" + tree, usedforsecurity=False
    ).hexdigest()
    require(
        payload.startswith(b"tree " + identity.encode("ascii") + b"\n"),
        "根目录与真实提交不符",
    )
    return identity


def children(raw):
    cursor = 0
    while cursor < len(raw):
        end = raw.find(b"\0", cursor)
        require(end > cursor and end + 21 <= len(raw), "Git 树缺少目录记录")
        fields = raw[cursor:end].split(b" ", 1)
        require(
            len(fields) == 2
            and fields[0] in (b"40000", b"100644", b"100755", b"160000", b"120000"),
            "Git 树条目无效",
        )
        if fields[0] == b"40000":
            yield raw[end + 1 : end + 21].hex()
        cursor = end + 21


def directories(root, batch):
    directory = {}
    stream = BytesIO(batch)
    while stream.tell() < len(batch):
        header = re.fullmatch(rb"([a-f0-9]{40}) tree (\d+)\n", stream.readline(96))
        require(header, "只能恢复目录元数据")
        key = header[1].decode("ascii")
        length = int(header[2])
        require(key not in directory and length < len(batch), "目录记录重复或损坏")
        raw = stream.read(length)
        require(len(raw) == length and stream.read(1) == b"\n", "目录记录不完整")
        # Validate each object before writing it anywhere.
        tree_id(b"tree " + header[1] + b"\n", raw)
        directory[key] = raw
    todo = list(children(root))
    seen = set()
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        require(key in directory, "提交缺少子目录")
        seen.add(key)
        todo.extend(children(directory[key]))
    require(seen == directory.keys(), "提交包含不可达子目录")
    return directory


def capture(repo, provenance, payload, tree, batch=None):
    require(provenance.get("anonymous") is True, "仅支持公开快照")
    desc = verify(payload, provenance["commit"], provenance["committed_at"])
    desc["root_tree"] = tree_id(payload, tree)
    if batch is not None:
        desc["directory_count"] = 1 + len(directories(tree, batch))
        desc["directory_sha256"] = hashlib.sha256(batch).hexdigest()
        with (folder(repo["id"]) / "directories").open("xb") as file:
            file.write(batch)
    with (folder(repo["id"]) / "root_tree").open("xb") as file:
        file.write(tree)
    with (folder(repo["id"]) / "revision").open("xb") as file:
        file.write(payload)
    return desc


def restore(project, root):
    desc = project.get("revision")
    if not desc:
        return
    provenance = project["provenance"]
    require(
        provenance.get("anonymous") is True
        and not (root / ".git").exists()
        and not (root / ".git").is_symlink(),
        "不覆盖任何检出目录",
    )
    source = folder(project["id"]) / "revision"
    require(source.is_file() and not source.is_symlink(), "缺少提交元数据")
    payload = source.read_bytes()
    commit = provenance["commit"]
    expected = verify(payload, commit, provenance["committed_at"])
    tree = None
    if "root_tree" in desc:
        path = source.with_name("root_tree")
        require(path.is_file() and not path.is_symlink(), "缺少根目录元数据")
        tree = path.read_bytes()
        expected["root_tree"] = tree_id(payload, tree)
    directory = {}
    if "directory_sha256" in desc:
        path = source.with_name("directories")
        require(
            tree is not None and path.is_file() and not path.is_symlink(),
            "缺少目录元数据",
        )
        batch = path.read_bytes()
        directory = directories(tree, batch)
        expected["directory_count"] = 1 + len(directory)
        expected["directory_sha256"] = hashlib.sha256(batch).hexdigest()
    require(desc == expected, "提交元数据已变化")
    meta = root / ".git"
    meta.mkdir(mode=0o755)
    dest = meta / "objects" / commit[:2]
    dest.mkdir(parents=True)
    (meta / "refs" / "heads").mkdir(parents=True)
    (meta / "HEAD").write_text(commit + "\n", encoding="ascii")
    (meta / "shallow").write_text(commit + "\n", encoding="ascii")
    encoded = b"commit " + str(len(payload)).encode("ascii") + b"\0" + payload
    (dest / commit[2:]).write_bytes(zlib.compress(encoded))
    if tree is not None:
        directory[desc["root_tree"]] = tree
    for oid, tree in directory.items():
        dest = meta / "objects" / oid[:2]
        dest.mkdir(exist_ok=True)
        (dest / oid[2:]).write_bytes(
            zlib.compress(b"tree " + str(len(tree)).encode("ascii") + b"\0" + tree)
        )
    return desc


def validate_links(project, entries):
    """Require the path, mode and object ID in the detached commit's own tree."""
    base = folder(project["id"])
    revision = project["revision"]
    payload, tree, batch = [(base / k).read_bytes() for k in ("revision", "root_tree", "directories")]
    prov = project["provenance"]
    desc = verify(payload, prov["commit"], prov["committed_at"])
    desc["root_tree"] = tree_id(payload, tree)
    directory = directories(tree, batch)
    desc["directory_count"] = len(directory) + 1
    desc["directory_sha256"] = hashlib.sha256(batch).hexdigest()
    require(desc == revision, "源码提交的目录树与声明不同")
    directory[desc["root_tree"]] = tree
    parsed = {}

    def ls(oid):
        if oid not in parsed:
            cursor = 0
            raw = directory[oid]
            files = {}
            while cursor < len(raw):
                end = raw.index(b"\0", cursor)
                mode,name = raw[cursor:end].split(b" ",1)
                require(name not in files, "Git 目录含重名对象")
                files[name]=(mode,raw[end+1:end+21].hex())
                cursor = end+21
            parsed[oid] = files
        return parsed[oid]

    for item in entries:
        mode,oid = b"40000",desc["root_tree"]
        for part in item["path"].split("/"):
            require(mode == b"40000", "链接的父级必须是目录")
            mode,oid = ls(oid).get(part.encode(),(None,None))
        require(mode == b"120000" and oid == item["oid"], "链接对象未绑定到提交")
