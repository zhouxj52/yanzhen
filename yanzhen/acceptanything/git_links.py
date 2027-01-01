"""Reconstruct only relative, fully inventoried public Git links in a disposable execution copy.

No link is ever followed in a checkout or installed in a saved source snapshot.
Validate the complete graph before writing even the first link. Any ambiguity
remains an explicit omission. The offline review replays the pure checks.
"""

import hashlib
import os
import re
from pathlib import Path

from ..verifyagent.projects import excluded, relative_name
from ..verifyagent.schema import digest
from .formats import require


# BEGIN GIT LINK CHECKS
def link_blob(raw):
    data = raw.encode("utf-8", errors="strict")
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
    ).hexdigest()


def link_component(part):
    return bool(
        part
        and not part.endswith((" ", "."))
        and part not in (".", "..")
        and part.casefold()
        not in {
            ".git",
            ".svn",
            ".hg",
            ".ssh",
            ".aws",
            ".azure",
            "__pycache__",
            "node_modules",
            ".cache",
            ".artifacts",
            ".tmp",
            ".venv",
            "venv",
            ".idea",
            ".npmrc",
            ".pypirc",
            "id_rsa",
            "id_ed25519",
            "credentials",
        }
        and not part.casefold().startswith(".env")
        and not part.casefold().endswith(
            (".pem", ".key", ".p12", ".pfx", ".log", ".zip", ".pyc")
        )
    )


def link_target(name, text):
    from pathlib import PurePosixPath

    if (
        not isinstance(text, str)
        or not text
        or text.startswith("/")
        or "//" in text
        or re.search(r"[\x00-\x1f\x7f:\\]", text)
        or not name
        or name.startswith("/")
        or re.search(r"[\x00-\x1f\x7f:\\]", name)
        or "//" in name
    ):
        raise ValueError("非相对链接")
    if not all(link_component(s) for s in name.split("/")):
        raise ValueError("非公开链接名")
    parts = list(PurePosixPath(name).parts[:-1])
    descending = False
    for part in text.split("/"):
        if part == "..":
            # Never simplify "possibly-link/../other" in untrusted paths.
            if not parts or descending:
                raise ValueError("链接出界或跳过目录")
            parts.pop()
        elif part != ".":
            if not link_component(part):
                raise ValueError("非公开目标")
            parts.append(part)
            descending = True
    target = "/".join(parts)
    if not target or name.startswith(target + "/") or name == target:
        raise ValueError("循环链接")
    return target


def link_description(name, text, oid, files, omitted):
    """files maps regular files in the immutable snapshot to content hashes."""
    target = link_target(name, text)
    if link_blob(text) != oid or omitted.get(name) != "link":
        raise ValueError("链接对象或清单不一致")
    if target in files:
        members = {target: files[target]}
        kind = "file"
    else:
        prefix = target + "/"
        members = {key: sha for key, sha in files.items() if key.startswith(prefix)}
        kind = "directory"
    if (
        not members
        or target in omitted
        or name in files
        or any(
            target.startswith(key + "/") or key.startswith(target + "/")
            for key in omitted
        )
    ):
        raise ValueError("目标缺失、嵌套或含未收录文件")
    for key in members:
        if not all(link_component(part) for part in key.split("/")):
            raise ValueError("链接成员不可用")
    return {
        "path": name,
        "raw": text,
        "target": target,
        "oid": oid,
        "kind": kind,
        "members": len(members),
        "content": digest(members),
    }


def link_receipt(project):
    provenance = project.get("provenance", {})
    links = provenance.get("inputs", {}).get("internal_links")
    if not links:
        return None
    return {
        "protocol": "git-relative-v1",
        "scope": "temporary_source",
        "snapshot": project["source_sha256"],
        "commit": provenance["commit"],
        "manifest": digest(links),
        "restored": [r["path"] for r in links],
    }


# END GIT LINK CHECKS


def capture(root, records, files, omitted):
    if not records:
        return []
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    missing = {x["path"]: x["reason"] for x in omitted}
    result = []
    for name, oid in sorted(records):
        try:
            link = root / name
            if (
                relative_name(name) != name
                or excluded(name)
                or not link.is_symlink()
                or link.parent.resolve(strict=True)
                != root.resolve() / Path(name).parent
            ):
                continue
            raw = os.readlink(link)
            item = link_description(name, raw, oid, hashes, missing)
            if not excluded(item["target"]):
                result.append(item)
        except (ValueError, OSError, RuntimeError):
            # Keep the original omission, including unsafe or unsupported links.
            continue
    return result


def stage(project, root):
    receipt = link_receipt(project)
    if not receipt:
        return None
    from ..verifyagent import source_flow
    from .revision import validate_links

    info = project["provenance"]
    inputs = info["inputs"]
    require(
        info.get("anonymous") is True and not root.is_symlink(),
        "链接限公开快照的临时副本",
    )
    saved, manifest = source_flow.read_snapshot(project["id"])
    root = root.resolve(strict=True)
    saved_root = source_flow.folder(project["id"]).resolve(strict=True)
    require(
        saved["source_sha256"] == project["source_sha256"]
        and saved["provenance"] == info
        and not root.is_relative_to(saved_root)
        and not saved_root.is_relative_to(root),
        "链接记录与快照不一致或影响存档",
    )
    entries = inputs["internal_links"]
    validate_links(project, entries)
    hashes = {name: meta["sha256"] for name, meta in manifest.items()}
    omitted = {x["path"]: x["reason"] for x in inputs["omitted"]}
    require(len(set(receipt["restored"])) == len(entries), "链接路径重复")
    for item in entries:
        name, target = item["path"], item["target"]
        require(
            link_description(name, item["raw"], item["oid"], hashes, omitted) == item,
            "链接描述不匹配",
        )
        link = root / name
        path = root / target
        require(
            path.resolve(strict=True) == path
            and link.parent.resolve() == link.parent
            and not link.exists()
            and not link.is_symlink(),
            "不能覆盖或跨越链接",
        )
        actual = {}
        if path.is_file():
            candidates = [path]
        else:
            require(path.is_dir(), "目标类型不受支持")
            candidates = path.rglob("*")
        for f in candidates:
            require(
                not f.is_symlink() and (f.is_dir() or f.is_file()),
                "链接目标不是普通文件",
            )
            if f.is_file():
                actual[f.relative_to(root).as_posix()] = hashlib.sha256(
                    f.read_bytes()
                ).hexdigest()
        require(digest(actual) == item["content"], "链接内容不匹配")
    installed = []
    try:
        for item in entries:
            dest = root / item["path"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(
                item["raw"], target_is_directory=item["kind"] == "directory"
            )
            installed.append(dest)
            require(
                dest.resolve(strict=True) == root / item["target"]
                and os.readlink(dest) == item["raw"],
                "临时链接未指向原目标",
            )
    except BaseException:
        for path in reversed(installed):
            path.unlink()
        raise
    return receipt
