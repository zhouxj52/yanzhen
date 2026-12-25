"""Replay a frozen workspace without loading repository hooks, credentials or registry settings."""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import re
from pathlib import Path

import yaml

from .formats import require

NAME = r"(?:@[A-Za-z0-9_-][\w.-]*/)?[A-Za-z0-9_-][\w.-]*"
GROUPS = ("dependencies", "optionalDependencies", "devDependencies")
VERSION = r"(?:9|10|11|12)\.\d+\.\d+"


class Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent), "锁文件不能含别名")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        out = super().construct_mapping(node, deep=deep)
        require(len(out) == len(node.value), "pnpm 锁存在重复键")
        return out


def manager(pkg):
    declared = pkg.get("packageManager")
    fallback = (pkg.get("devEngines") or {}).get("packageManager")
    if isinstance(fallback, dict):
        require(
            fallback.get("name") == "pnpm" and isinstance(fallback.get("version"), str),
            "工作区管理器声明不匹配",
        )
        second = "pnpm@" + fallback["version"]
        require(not declared or second == declared, "pnpm 版本冲突")
        declared = second
    require(
        isinstance(declared, str) and re.fullmatch("pnpm@" + VERSION, declared),
        "需要明确的 pnpm 版本",
    )
    return declared


def integrity(value):
    if not isinstance(value, str):
        return False
    kind, _, encoded = value.partition("-")
    if kind not in {"sha256", "sha384", "sha512"}:
        return False
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        return False
    return (
        len(raw) == int(kind[3:]) // 8
        and base64.b64encode(raw).decode("ascii") == encoded
    )


def verify_packages(table):
    require(
        isinstance(table, dict)
        and str(table.get("lockfileVersion")) == "9.0"
        and isinstance(table.get("importers"), dict)
        and "." in table["importers"]
        and isinstance(table.get("packages", {}), dict),
        "需要 pnpm v9 锁及根工作区",
    )
    for key, spec in table.get("packages", {}).items():
        resolution = spec.get("resolution", {}) if isinstance(spec, dict) else {}
        require(
            isinstance(key, str)
            and re.fullmatch(NAME + r"@[\w.+-]+", key)
            and isinstance(resolution, dict)
            and set(resolution) == {"integrity"}
            and integrity(resolution["integrity"]),
            "存在非公共或未校验的 pnpm 依赖",
        )


def load(lock, package):
    # pnpm 11 can record the pinned package manager in a separate first document.
    executable = manager(package)
    require(
        not any(
            isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
            for t in yaml.scan(lock, Loader=Loader)
        ),
        "请展开 pnpm 锁文件锚点",
    )
    docs = list(yaml.load_all(lock, Loader=Loader))
    require(len(docs) in (1, 2), "pnpm 锁文档数量不匹配")
    for t in docs:
        verify_packages(t)
    if len(docs) == 2:
        tool = docs[0]
        info = tool["importers"]["."]
        require(
            isinstance(info, dict)
            and set(tool["importers"]) == {"."}
            and set(info) <= {"configDependencies", "packageManagerDependencies"}
            and not info.get("configDependencies")
            and not set(tool)
            - {"lockfileVersion", "importers", "packages", "snapshots", "settings"}
            and isinstance(info.get("packageManagerDependencies"), dict),
            "首段不是独立包管理器锁",
        )
        pinned = info["packageManagerDependencies"]
        version = executable.split("@")[-1]
        require(
            executable.startswith(("pnpm@11.", "pnpm@12."))
            and set(pinned) <= {"pnpm", "@pnpm/exe"}
            and "pnpm" in pinned
            and all(
                isinstance(v, dict)
                and v.get("version") == version
                and v.get("specifier") == version
                for v in pinned.values()
            ),
            "包管理器锁与声明不同步",
        )
    # Ignore prose deprecation notices. Integrity and origins still apply to all package rows.
    filtered = re.sub(rb"(?m)^[ \t]*deprecated:[^\r\n]*", b"", lock)
    require(
        not re.search(
            rb"(?i)(?:https?://|git\+|(?<![\w.-])(?:file|git|github|ssh):[^\s])",
            filtered,
        )
        and not package.get("pnpm"),
        "pnpm 需要特殊来源或配置",
    )
    return docs[-1]


def safe_member(rel):
    return bool(
        isinstance(rel, str)
        and re.fullmatch(r"[\w-]+(?:/[\w-]+)*", rel)
        and not {"node_modules", "vendor"}.intersection(rel.split("/"))
    )


def check_manifest(table, rel, pkg, lookup):
    for group in GROUPS:
        values = pkg.get(group, {})
        require(isinstance(values, dict), "工作区依赖格式错误")
        for key, val in values.items():
            require(
                re.fullmatch(NAME, key) and isinstance(val, str), "工作区依赖格式无效"
            )
            if val.startswith("link:"):
                locked = table["importers"][rel].get(group, {}).get(key, {})
                require(
                    key in lookup
                    and lookup[key] not in (".", rel)
                    and safe_member(lookup[key])
                    and val == "link:" + posixpath.relpath(lookup[key], rel)
                    and locked.get("specifier") == val
                    and locked.get("version") == val,
                    "工作区链接与成员名或锁不符",
                )
            elif val.startswith("workspace:"):
                locked = table["importers"][rel].get(group, {}).get(key, {})
                require(
                    (
                        re.fullmatch(r"workspace:[\w.^~<>=*| +_-]+", val)
                        or key in lookup
                        and val == "workspace:" + posixpath.relpath(lookup[key], rel)
                    )
                    and locked.get("specifier") == val
                    and key in lookup
                    and lookup[key] != rel
                    and locked.get("version")
                    == "link:" + posixpath.relpath(lookup[key], rel),
                    "工作区依赖未绑定到唯一的相邻成员",
                )
            elif val.startswith("npm:"):
                require(
                    re.fullmatch("npm:" + NAME + r"@[\w.+^~-]+", val)
                    and table["importers"][rel]
                    .get(group, {})
                    .get(key, {})
                    .get("specifier")
                    == val,
                    "npm 别名与锁不一致",
                )
            else:
                require(
                    re.fullmatch(r"[\w.^~<>=*| +_-]+", val),
                    "仅支持 npm 公共版本或已核对的工作区依赖",
                )
    for group in GROUPS:
        for key, v in table["importers"][rel].get(group, {}).items():
            require(isinstance(v, dict), "工作区声明缺失")
            if str(v.get("version", "")).startswith("link:") or str(
                v.get("specifier", "")
            ).startswith("workspace:"):
                require(
                    str(pkg.get(group, {}).get(key, "")).startswith(
                        ("workspace:", "link:")
                    ),
                    "锁中存在未授权的成员链接",
                )


def assemble(root, ws, table, files, package):
    from .assets import workspace_settings

    require(
        isinstance(ws, dict) and isinstance(ws.get("packages"), list),
        "工作区成员未声明",
    )
    members = sorted(set(table["importers"]) - {"."})
    configs = {".": package}
    for rel in members:
        require(
            safe_member(rel)
            and any(
                p == rel or p == str(Path(rel).parent) + "/*" for p in ws["packages"]
            ),
            "工作区成员未声明或路径异常",
        )
        child = root / rel
        require(
            child.resolve().is_relative_to(root.resolve())
            and not (child / "package.json").is_symlink()
            and (child / "package.json").is_file()
            and not (child / "pnpm-lock.yaml").exists()
            and not (child / "package-lock.json").exists(),
            "工作区成员来源不明确",
        )
        data = (child / "package.json").read_bytes()
        cfg = json.loads(data)
        require(
            not cfg.get("pnpm") and not cfg.get("packageManager"),
            "子项目另有包管理配置",
        )
        configs[rel] = cfg
        files[rel + "/package.json"] = data
    names = {}
    for name, cfg in configs.items():
        key = cfg.get("name")
        if key:
            require(
                re.fullmatch(NAME, key) and key not in names, "多个成员声明同一包名"
            )
        if key:
            names[key] = name
    for rel, cfg in configs.items():
        for group in GROUPS:
            for key, value in cfg.get(group, {}).items():
                if isinstance(value, str) and value.startswith("link:"):
                    target = posixpath.normpath(posixpath.join(rel, value[5:]))
                    if (
                        safe_member(target)
                        and target in configs
                        and not configs[target].get("name")
                    ):
                        require(
                            names.setdefault(key, target) == target,
                            "未命名成员别名冲突",
                        )
    for name, cfg in configs.items():
        check_manifest(table, name, cfg, names)
    normalized = dict(ws, packages=["."])
    linker = normalized.pop("nodeLinker", "isolated")
    require(linker in {"isolated", "hoisted"}, "未知的工作区链接方式")
    patches = normalized.pop("patchedDependencies", {})
    policy = workspace_settings(normalized, table)
    policy["packages"] = members
    if "nodeLinker" in ws:
        policy["nodeLinker"] = linker
    require(
        isinstance(patches, dict)
        and set(patches) == set(table.get("patchedDependencies", {})),
        "补丁清单与锁不一致",
    )
    for key, rel in patches.items():
        require(
            re.fullmatch(NAME + r"@[\w.+-]+", key)
            and isinstance(rel, str)
            and re.fullmatch(r"patches/[\w@.+_-]+\.patch", rel)
            and (root / rel).resolve().is_relative_to(root.resolve())
            and (root / rel).is_file()
            and not (root / rel).is_symlink(),
            "补丁文件不在独立工作区内",
        )
        data = (root / rel).read_bytes()
        h = table["patchedDependencies"][key]
        require(hashlib.sha256(data).hexdigest() == h, "补丁与锁定摘要不同")
        # Reject non-package paths and special file types before preparing dependency-only build inputs.
        require(
            b"diff --git " in data
            and not re.search(
                rb"(?m)^(?:new file mode|new mode) (?:120|160)|^GIT binary patch|^(?:rename|copy) (?:from|to) ",
                data,
            ),
            "补丁含不支持的文件操作",
        )
        for line in data.splitlines():
            if line.startswith(b"diff --git "):
                parts = line[len(b"diff --git ") :].split()
                require(
                    len(parts) == 2
                    and parts[0].startswith(b"a/")
                    and parts[1].startswith(b"b/"),
                    "补丁路径异常",
                )
            elif line.startswith((b"+++ ", b"--- ")):
                parts = [line[4:]]
            else:
                continue
            for part in parts:
                require(
                    part == b"/dev/null"
                    or (
                        re.fullmatch(rb"[ab]/[\w.+@/-]+", part)
                        and not any(
                            s in (b"", b".", b"..", b".git") for s in part.split(b"/")
                        )
                    ),
                    "补丁路径越界",
                )
        files[rel] = data
    if patches:
        policy["patchedDependencies"] = patches
    files["pnpm-workspace.yaml"] = yaml.safe_dump(policy, sort_keys=True).encode()
    key = b"pnpm-members-v3" + b"".join(
        name.encode() + b"\x00" + hashlib.sha256(data).digest()
        for name, data in sorted(files.items())
    )
    return key, files


def build_order(files, target):
    """A topological walk over the verified workspace. Never include the caller."""
    members = {
        str(Path(name).parent): json.loads(data)
        for name, data in files.items()
        if name.endswith("/package.json")
    }
    lookup = {row["name"]: name for name, row in members.items() if row.get("name")}
    done = set()
    visiting = set()
    order = []

    def visit(rel):
        if rel in done:
            return
        require(rel not in visiting, "成员构建依赖存在循环")
        visiting.add(rel)
        m = members[rel]
        for g in GROUPS:
            for k, v in m.get(g, {}).items():
                if v.startswith("link:"):
                    child = posixpath.normpath(posixpath.join(rel, v[5:]))
                    require(
                        child in members
                        and members[child].get("name", k) == k
                        and lookup.setdefault(k, child) == child,
                        "链接成员未核实",
                    )
        names = {
            k
            for g in GROUPS
            for k, v in m.get(g, {}).items()
            if v.startswith(("workspace:", "link:"))
        }
        require(names <= lookup.keys(), "依赖须绑定到唯一可构建的成员")
        children = {lookup[k] for k in names}
        for child in sorted(children):
            visit(child)
        visiting.remove(rel)
        done.add(rel)
        if (
            rel != target
            and isinstance(m.get("scripts", {}).get("build"), str)
            and m["scripts"]["build"].strip()
        ):
            order.append(rel)

    require(target in members, "目标成员未列在锁中")
    visit(target)
    return order


def prepare_members(source, target, container):
    """Build dependencies in the same offline copy. Keep each result separate."""
    from .assets import member, build_command, build_env
    from .sandbox import dependency_files
    from ..verifyagent.source_runner import docker
    from .runtime import diagnostic

    if not member(source, target):
        return []
    _, files = dependency_files(source, "js")
    rows = []
    for rel in build_order(files, target):
        command = build_command(source, rel)
        proc = docker(
            "exec",
            *build_env(),
            "-w",
            "/tmp/project/" + rel,
            container,
            "sh",
            "-c",
            '"$@" 2>&1',
            "build",
            *command,
            timeout=220,
            capture=True,
            check=False,
        )
        rows.append(
            dict(
                workdir=rel,
                command=command,
                exit_code=proc.returncode,
                output_sha256=hashlib.sha256(proc.stdout).hexdigest(),
                diagnostic=diagnostic(proc.stdout) if proc.returncode else None,
            )
        )
    return rows


def register_suites(sb):
    """Supplement an opaque root wrapper with independently declared member tests."""
    from .restoration import js_test
    from .sandbox import dependency_files

    from .npm_workspace import declares

    root = sb.root
    if not declares(root, ".") and not (
        (root / "pnpm-workspace.yaml").is_file() and (root / "pnpm-lock.yaml").is_file()
    ):
        return
    _, inputs = dependency_files(root, "js")
    for f, data in inputs.items():
        if not f.endswith("/package.json"):
            continue
        rel = str(Path(f).parent)
        cmd = json.loads(data).get("scripts", {}).get("test")
        if not isinstance(cmd, str):
            continue
        # Only literal runner flags. Do not evaluate launchers, command substitution or inherited options.
        line = cmd.strip()
        prefix = re.fullmatch(
            r'(?:cross-env +)?NODE_OPTIONS=(?:--experimental-vm-modules|"\$\{NODE_OPTIONS:-\} --experimental-vm-modules") +(NODE_ENV=test +)?(jest(?: .*)?)',
            line,
        )
        if prefix:
            line = prefix[2]
        try:
            recipe = js_test(line)
        except ValueError:
            continue
        if not recipe or recipe[0] not in {"jest", "vitest"}:
            continue
        runner, args = recipe
        key = runner + "-" + hashlib.sha256(rel.encode()).hexdigest()[:12]
        if key in sb.project["runners"]:
            continue
        sb.project.setdefault("nested_tests", {})[key] = dict(
            workspace=True,
            tool=runner,
            args=args,
            vm_modules=bool(prefix),
            test_env=bool(prefix and prefix[1]),
        )
        sb.project["workdirs"][key] = rel
        sb.project["runners"][key] = None
