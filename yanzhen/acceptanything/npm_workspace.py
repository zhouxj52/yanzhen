"""Bind npm workspace manifests to v2/v3 lockfiles before offline execution."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from .formats import require
from .pnpm import GROUPS, NAME, integrity, safe_member
from .restoration import npm_entry


def unique(items):
    data = dict(items)
    require(len(data) == len(items), "npm 工作区存在重复键")
    return data


def patterns(spec):
    declarations = spec.get("workspaces")
    if isinstance(declarations, dict):
        require(set(declarations) == {"packages"}, "工作区含不支持的安装策略")
        declarations = declarations["packages"]
    require(
        isinstance(declarations, list)
        and declarations
        and all(
            isinstance(v, str)
            and (safe_member(v) or v.endswith("/*") and safe_member(v[:-2]))
            for v in declarations
        ),
        "npm 工作区路径不明确",
    )
    require(len(declarations) == len(set(declarations)), "npm 重复工作区路径")
    return declarations


def match(rel, entries):
    return safe_member(rel) and any(
        rel == i or (i.endswith("/*") and str(Path(rel).parent) == i[:-2])
        for i in entries
    )


def declares(root, rel):
    spec = root / "package.json"
    if not (root / "package-lock.json").is_file() or not spec.is_file():
        return False
    obj = json.loads(spec.read_bytes(), object_pairs_hook=unique)
    if not obj.get("workspaces"):
        return False
    return rel == "." or match(rel, patterns(obj))


def member_overrides(member, config, table):
    # npm applies overrides only from the installation root. Keep the member's
    # bytes intact and allow inert declarations only for named, direct deps.
    declarations = config.get("overrides", {})
    return isinstance(declarations, dict) and all(
        member
        and re.fullmatch(NAME, name)
        and any(name in config.get(group, {}) for group in GROUPS)
        and any(
            key in table and not table[key].get("link")
            for key in (f"{member}/node_modules/{name}", f"node_modules/{name}")
        )
        and isinstance(version, str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        for name, version in declarations.items()
    )


def binding(files):
    """Identify installs that rely on npm's root-only override and name rules."""
    if "package-lock.json" not in files:
        return []
    members = sorted(k for k in files if k.endswith("/package.json"))
    if not members:
        return []
    table = json.loads(files["package-lock.json"])["packages"]
    result = []
    for path in members:
        member = str(Path(path).parent)
        package = json.loads(files[path])
        count = len(package.get("overrides", {}))
        inferred = "name" not in table[member]
        if count or inferred:
            result.append(
                dict(
                    path=member,
                    name=package["name"],
                    inferred_name=inferred,
                    inactive_member_overrides=count,
                )
            )
    return result


def material(root, pkg_blob, lock_blob):
    spec = json.loads(pkg_blob, object_pairs_hook=unique)
    lock = json.loads(lock_blob, object_pairs_hook=unique)
    require(
        lock["lockfileVersion"] in (2, 3)
        and not (root / "pnpm-workspace.yaml").exists(),
        "npm 工作区与其他配置冲突",
    )
    table = lock["packages"]
    entries = patterns(spec)
    require(
        isinstance(table, dict)
        and "" in table
        and table[""].get("workspaces") == spec["workspaces"],
        "工作区与 npm 锁不同步",
    )
    files = {"package.json": pkg_blob, "package-lock.json": lock_blob}
    members = sorted(k for k in table if k and "node_modules" not in k.split("/"))
    require(
        members and all(match(k, entries) for k in members),
        "锁中存在未声明的 npm 工作区",
    )
    # Explicit declarations and direct-child globs only. The declared set and
    # the frozen set must match, including members with no dependencies.
    actual = set()
    for entry in entries:
        if entry.endswith("/*"):
            base = root / entry[:-2]
            require(
                base.is_dir() and base.resolve() == root.resolve() / entry[:-2],
                "工作区目录无效",
            )
            actual.update(
                x.parent.relative_to(root).as_posix()
                for x in base.glob("*/package.json")
            )
        else:
            actual.add(entry)
    require(actual == set(members), "npm 工作区与目录或锁不一致")
    legal = {}
    for member in ["", *members]:
        source = root / member / "package.json"
        require(
            source.is_file()
            and source.resolve() == root.resolve() / member / "package.json"
            and source.resolve().is_relative_to(root.resolve()),
            "npm 成员清单不是普通文件",
        )
        if member:
            require(
                not any(
                    (root / member / f).exists()
                    for f in (
                        "package-lock.json",
                        "pnpm-lock.yaml",
                        "npm-shrinkwrap.json",
                    )
                ),
                "成员另有独立锁",
            )
        data = source.read_bytes()
        config = json.loads(data, object_pairs_hook=unique)
        row = table[member]
        require(
            isinstance(row, dict)
            and not (set(row) & {"resolved", "integrity", "link"})
            and not config.get("pnpm")
            and member_overrides(member, config, table)
            and not (member and config.get("workspaces")),
            "成员有未绑定的安装配置",
        )
        for field in ("name", "version", *GROUPS, "peerDependencies"):
            # npm omits a member name equal to its folder name. The root link
            # below must still prove both the exact package name and the target.
            if member and field == "name" and "name" not in row:
                require(config.get(field) == Path(member).name, "npm 成员包名未绑定")
            else:
                require(config.get(field) == row.get(field), "npm 工作区声明已变化")
        for field in (*GROUPS, "peerDependencies"):
            for name, version in config.get(field, {}).items():
                require(
                    re.fullmatch(NAME, name)
                    and isinstance(version, str)
                    and re.fullmatch(r"[\w.^~<>=*| +_-]+", version),
                    "成员依赖必须为公共版本",
                )
        if member:
            name = config.get("name")
            require(
                isinstance(name, str)
                and re.fullmatch(NAME, name)
                and name not in legal,
                "成员包名无效或不唯一",
            )
            legal[name] = member
            files[member + "/package.json"] = data
    linked = set()
    for k, row in table.items():
        if not k or k in members:
            continue
        require(isinstance(row, dict), "锁条目无效")
        if row.get("link"):
            name = k.removeprefix("node_modules/")
            require(
                name in legal
                and k == "node_modules/" + name
                and type(row["link"]) is bool
                and set(row) == {"resolved", "link"}
                and legal[name] == row["resolved"],
                "npm 链接未绑定到声明成员",
            )
            linked.add(name)
            continue
        rel = k
        if not k.startswith("node_modules/"):
            prefix, sep, rel = k.partition("/node_modules/")
            require(sep and prefix in members, "npm 嵌套包路径越界")
            rel = "node_modules/" + rel
        require(
            bool(
                re.fullmatch(
                    r"node_modules/" + NAME + r"(?:/node_modules/" + NAME + r")*", rel
                )
            )
            and npm_entry({rel: row}, rel)
            and integrity(row.get("integrity"))
            and str(row.get("resolved", "")).startswith("https://registry.npmjs.org/"),
            "成员依赖缺少可信的公开来源或摘要",
        )
    require(linked == set(legal), "npm 锁未绑定所有成员")
    cache = b"npm-workspace-v1\0" + b"".join(
        f.encode() + b"\0" + hashlib.sha256(raw).digest()
        for f, raw in sorted(files.items())
    )
    return cache, files


def mount_script(files):
    """Reproduce relative npm links in an isolated copy with no writable host mount."""
    commands = [
        "cd /tmp/project",
        "cmp /deps/package-lock.json package-lock.json",
        "cmp /deps/package.json package.json",
        "test ! -e node_modules",
        "cp -R /deps/node_modules .",
    ]
    for f in sorted(files):
        if f.endswith("/package.json"):
            member = str(Path(f).parent)
            require(safe_member(member), "成员路径错误")
            commands.extend(
                [
                    f'cmp "/deps/{f}" "{f}"',
                    f'if test -d "/deps/{member}/node_modules"; then test ! -e "{member}/node_modules"; cp -R "/deps/{member}/node_modules" "{member}/"; fi',
                ]
            )
    return "; ".join(commands) + "; "


def web_output(root, entry, files):
    """Bind only a statically referenced asset directory to exactly one Vite output."""
    import esprima
    from .assets import output_path

    try:
        tokens = esprima.tokenize(entry.read_text(errors="replace"))
    except (esprima.Error, TypeError, ValueError, IndexError, RecursionError):
        return
    v = [t.value for t in tokens]
    refs = set()
    for i in range(len(v) - 10):
        if (
            v[i] != "const"
            or v[i + 2 : i + 7] != ["=", "join", "(", "__dirname", ","]
            or v[i + 8] != ")"
        ):
            continue
        if tokens[i + 7].type != "String" or not re.fullmatch(
            r"""['"][./\w-]+['"]""", v[i + 7]
        ):
            continue
        if not any(
            v[j : j + 4] == [".", "static", "(", v[i + 1]] for j in range(len(v) - 3)
        ):
            continue
        p = (entry.parent / v[i + 7][1:-1]).resolve()
        if p.is_relative_to(root.resolve()) and not p.exists():
            refs.add(p)
    if len(refs) != 1:
        return
    matches = []
    for name in files:
        if not name.endswith("/package.json"):
            continue
        rel = str(Path(name).parent)
        dest = output_path(root, rel)
        if dest and (root / dest).resolve() in refs:
            matches.append(rel)
    if len(matches) == 1:
        return matches[0]


def container_member(root, service):
    """Join a root build context to one member using the final image's command and COPY."""
    from .runtime import node_entry

    build = service.get("build")
    path = (
        build.get("dockerfile", "Dockerfile")
        if isinstance(build, dict)
        else "Dockerfile"
    )
    if (
        path not in ("Dockerfile", "Containerfile")
        or service.get("command")
        or service.get("entrypoint")
    ):
        return
    recipe = root / path
    if not recipe.is_file() or recipe.is_symlink() or not declares(root, "."):
        return
    body = recipe.read_text(errors="replace").replace(chr(92) + chr(10), " ")
    stages = re.split(r"(?im)^[ \t]*FROM[ \t]+[^\n]+\n", body)
    if len(stages) < 2:
        return
    final = stages[-1]
    commands = re.findall(r"(?im)^[ \t]*(?:CMD|ENTRYPOINT)[ \t]+([^\n]+)", final)
    if len(commands) != 1:
        return
    try:
        args = json.loads(commands[0])
    except ValueError:
        return
    if (
        not isinstance(args, list)
        or len(args) != 2
        or args[0] != "node"
        or not isinstance(args[1], str)
    ):
        return
    copies = re.findall(
        r"(?im)^[ \t]*COPY[ \t]+([\w./-]+)[ \t]+(?:\./?|/app/?)[ \t]*$", final
    )
    if len([k for k in copies if k.endswith("/package.json")]) != 1:
        return
    _, files = material(
        root,
        (root / "package.json").read_bytes(),
        (root / "package-lock.json").read_bytes(),
    )
    matches = []
    for f, data in files.items():
        if not f.endswith("/package.json") or f not in copies:
            continue
        member = Path(f).parent
        opt = node_entry(root / member, json.loads(data))
        if not opt or opt[2] or args[1] not in (opt[0], "./" + opt[0]):
            continue
        first = opt[0].split("/")[0]
        if not re.search(
            r"(?im)^[ \t]*COPY[ \t]+"
            + re.escape(member.as_posix() + "/" + first)
            + r"/?[ \t]+(?:\./|/app/)?"
            + re.escape(first)
            + r"/?[ \t]*$",
            final,
        ):
            continue
        matches.append(member.as_posix())
    if len(matches) == 1:
        return matches[0]
