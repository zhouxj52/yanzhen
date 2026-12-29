"""Bind a tagged Go service to a fresh Vite manifest and its emitted resources.

The repository, Makefile and JavaScript are data. Only a pre-existing locked
frontend runner may build, in its disposable, offline workspace. Untagged Go
tests keep their own build constraints and never inherit this service receipt.
"""

from __future__ import annotations

import json
import re
import shlex
import tempfile
from hashlib import sha256
from pathlib import Path, PurePosixPath

import esprima

from ..verifyagent.schema import digest
from .formats import require
from .runtime import npm_program

MANIFEST = ".vite/manifest.json"
NAME = r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*"
CONFIG = r"vite\.config\.(?:[cm]?[jt]s)"


def _unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "清单键重复")
    return data


def _path(root, name):
    require(
        isinstance(name, str)
        and name
        and not Path(name).is_absolute()
        and all(re.fullmatch(NAME, part) for part in Path(name).parts),
        "资源声明要求相对路径",
    )
    target = root / name
    require(
        target.resolve() == root.resolve() / target.relative_to(root),
        "资源声明经过符号链接",
    )
    return target


def _config(work, package):
    scripts = package.get("scripts")
    if not isinstance(scripts, dict) or not any(
        isinstance(package.get(k), dict) and "vite" in package[k]
        for k in ("devDependencies", "dependencies")
    ):
        return
    words = shlex.split(npm_program(scripts, "build"))
    if words[:1] == ["npx"]:
        words.pop(0)
    if not words or words.pop(0) not in (
        "vite",
        "node_modules/.bin/vite",
        "./node_modules/.bin/vite",
    ):
        return
    if words == ["build"]:
        configs = [
            p
            for p in work.glob("vite.config.*")
            if re.fullmatch(CONFIG, p.name) and p.is_file() and not p.is_symlink()
        ]
        if len(configs) == 1:
            return configs[0]
        return
    if words[:1] == ["build"]:
        words.pop(0)
    elif words[-1:] == ["build"]:
        words.pop()
    else:
        return
    if len(words) == 2 and words[0] in ("--config", "-c"):
        config = _path(work, words[1])
        if re.fullmatch(CONFIG, config.name) and config.is_file():
            return config


def _fields(node):
    require(node.type == "ObjectExpression", "需要明确的 Vite 配置对象")
    fields = {}
    for prop in node.properties:
        require(
            prop.type == "Property" and not prop.computed and prop.kind == "init",
            "不支持动态 Vite 选项",
        )
        key = prop.key.name if prop.key.type == "Identifier" else prop.key.value
        require(isinstance(key, str) and key not in fields, "配置项重复或不明确")
        fields[key] = prop.value
    return fields


def _literal(node):
    require(
        node.type == "Literal" and isinstance(node.value, str),
        "入口路径必须是字符串常量",
    )
    return node.value


def _inputs(node, config, folder, work):
    """Allow literal paths and a literal array mapped through path.resolve."""

    def resolved(call, variable=None):
        require(
            call.type == "CallExpression"
            and call.callee.name == "resolve"
            and len(call.arguments) == 2
            and call.arguments[0].name == "__dirname",
            "不支持动态入口生成器",
        )
        arg = call.arguments[1]
        if variable:
            require(
                arg.type == "Identifier" and arg.name == variable, "入口映射参数未绑定"
            )
        else:
            return _path(config.parent, _literal(arg))

    if node.type == "CallExpression" and node.callee.type == "MemberExpression":
        member = node.callee
        require(
            not member.computed
            and member.property.name == "map"
            and member.object.type == "ArrayExpression"
            and len(node.arguments) == 1,
            "需要有明确来源的入口列表",
        )
        fn = node.arguments[0]
        require(
            fn.type == "ArrowFunctionExpression"
            and len(fn.params) == 1
            and fn.params[0].type == "Identifier",
            "入口映射参数不明确",
        )
        resolved(fn.body, fn.params[0].name)
        paths = [_path(config.parent, _literal(v)) for v in member.object.elements]
    else:
        entries = (
            _fields(node).values()
            if node.type == "ObjectExpression"
            else node.elements
            if node.type == "ArrayExpression"
            else [node]
        )
        paths = [
            _path(work, _literal(v)) if v.type == "Literal" else resolved(v)
            for v in entries
        ]
    require(
        paths and len(set(paths)) == len(paths) and all(p.is_file() for p in paths),
        "前端入口重复或文件缺失",
    )
    return sorted(p.relative_to(folder).as_posix() for p in paths)


def _vite(config, work):
    # esprima predates import.meta. Normalize only this literal directory
    # token for parsing. No project plugin or JavaScript can run here.
    body = config.read_text(encoding="utf-8-sig")
    if "import.meta.dirname" in body:
        tokens = esprima.tokenize(body, {"range": True})
        spans = [
            (t.range[0], tokens[i + 4].range[1])
            for i, t in enumerate(tokens[:-4])
            if t.value == "import"
            and [v.value for v in tokens[i : i + 5]]
            == ["import", ".", "meta", ".", "dirname"]
        ]
        for start, end in reversed(spans):
            body = body[:start] + "__dirname" + body[end:]
    module = esprima.parseModule(body)
    (node,) = [
        n.declaration for n in module.body if n.type == "ExportDefaultDeclaration"
    ]
    if node.type == "CallExpression" and node.callee.name == "defineConfig":
        (node,) = node.arguments
    settings = _fields(node)
    folder = _path(work, _literal(settings["root"])) if "root" in settings else work
    build = _fields(settings["build"])
    require(build["manifest"].value is True, "构建未声明 Vite 产物清单")
    out = _path(folder, _literal(build["outDir"]) or ".")
    assets = _literal(build["assetsDir"]) if "assetsDir" in build else "assets"
    require(re.fullmatch(NAME, assets), "资产目录不明确")
    options = _fields(build.get("rollupOptions") or build["rolldownOptions"])
    return out, assets, _inputs(options["input"], config, folder, work), folder


def _tag_sources(backend, entry):
    """Extract a simple positive build constraint for this exact main package."""
    tags = {}
    for file in (
        backend / "Makefile",
        backend / "Dockerfile",
        backend / "Containerfile",
    ):
        if file.is_symlink() or not file.is_file():
            continue
        for line in file.read_text(errors="replace").replace("\\\n", " ").splitlines():
            prefix = r"\t+@?" if file.name == "Makefile" else r"(?i)\s*RUN\s+"
            if not re.match(prefix + r"(?:CGO_ENABLED=[01]\s+)?go\s+build\s+", line):
                continue
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                continue
            if words[-1] not in {entry, Path(entry).as_posix()} or any(
                re.search(r"[;&|<>]", w) for w in words
            ):
                continue
            names = [
                w.partition("=")[2] if "=" in w else words[i + 1]
                for i, w in enumerate(words[:-1])
                if w == "-tags" or w.startswith("-tags=")
            ]
            if len(names) == 1 and re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", names[0]):
                tags.setdefault(names[0], file)
    return tags


def _embed(folder, assets, tags):
    """Only the tagged file supplying the manifest may opt into service embedding."""
    matches = []
    for file in sorted(folder.glob("*.go")):
        if (
            not file.is_file()
            or file.is_symlink()
            or file.name.startswith((".", "_"))
            or file.name.endswith("_test.go")
        ):
            continue
        body = file.read_text(errors="replace")
        headers = re.findall(r"(?m)^//go:build[ \t]+([^\n]+)$", body)
        if len(headers) != 1 or headers[0].strip() not in tags:
            continue
        patterns = re.findall(r"(?m)^//go:embed[ \t]+([^\n]+)", body)
        paths = [p for line in patterns for p in line.split()]
        if MANIFEST not in paths or not any(p.startswith(assets + "/") for p in paths):
            continue
        if not re.search(r"(?m)^var[ \t]+\w+[ \t]+embed\.FS\s*$", body) or not all(
            p == MANIFEST or re.fullmatch(re.escape(assets) + r"/(?:\*|\*\.[\w]+)", p)
            for p in paths
        ):
            continue
        matches.append((file, headers[0].strip(), sorted(set(paths))))
    if len(matches) == 1:
        return matches[0]


def _candidate(root, backend, entry, rel, tags):
    work = _path(root, rel)
    package = _path(work, "package.json")
    config = _config(work, json.loads(package.read_bytes(), object_pairs_hook=_unique))
    if not config:
        return
    out, assets, inputs, folder = _vite(config, work)
    if not out.is_relative_to(backend) or not out.is_dir():
        return
    embed = _embed(out, assets, tags)
    if not embed:
        return
    source, tag, patterns = embed
    locks = [
        work / f
        for f in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
        if (work / f).is_file() and not (work / f).is_symlink()
    ]
    if len(locks) != 1:
        return
    files = [
        source,
        tags[tag],
        package,
        config,
        locks[0],
        *(folder / p for p in inputs),
    ]
    return {
        "protocol": "go-vite/v1",
        "module": backend.relative_to(root).as_posix(),
        "entry": entry,
        "workdir": rel,
        "output": out.relative_to(root).as_posix(),
        "assets": assets,
        "inputs": inputs,
        "root": folder.relative_to(root).as_posix(),
        "source": source.relative_to(root).as_posix(),
        "config": config.relative_to(root).as_posix(),
        "tag": tag,
        "patterns": patterns,
        "sources": {
            f.relative_to(root).as_posix(): sha256(f.read_bytes()).hexdigest()
            for f in files
        },
    }


def declare(root, backend, entry, workdirs):
    if (
        not backend.is_relative_to(root)
        or backend.resolve() != root.resolve() / backend.relative_to(root)
        or not re.fullmatch(r"\./[\w./-]+", entry)
        or ".." in Path(entry).parts
    ):
        return
    tags = _tag_sources(backend, entry)
    if not tags:
        return
    candidates = []
    for runner, rel in workdirs.items():
        if not runner.startswith("npm-build"):
            continue
        try:
            spec = _candidate(root, backend, entry, rel, tags)
        except (
            ValueError,
            KeyError,
            TypeError,
            IndexError,
            AttributeError,
            OSError,
            esprima.Error,
            RecursionError,
        ):
            # A missing or unrelated docs build cannot suppress another module.
            continue
        if spec:
            candidates.append(dict(spec, runner=runner))
    if len(candidates) == 1:
        return candidates[0]


def _index(plan, root, files):
    """Verify every entry, import, stylesheet and named asset against actual bytes."""
    sizes = {row["path"]: row["size"] for row in files}
    paths = set(sizes)
    require(
        sizes.get(MANIFEST) and len(paths) == len(files), "清单或产物缺失、为空或重复"
    )
    for path in paths:
        if path == MANIFEST:
            continue
        require(
            re.fullmatch(re.escape(plan["assets"]) + r"/" + NAME, path)
            and any(PurePosixPath(path).match(glob) for glob in plan["patterns"]),
            "产物不在嵌入声明范围内",
        )
    require(
        all(
            any(PurePosixPath(path).match(glob) for path in paths)
            for glob in plan["patterns"]
        ),
        "未满足所有 Go 嵌入声明",
    )
    manifest = json.loads((root / MANIFEST).read_bytes(), object_pairs_hook=_unique)
    require(isinstance(manifest, dict) and manifest, "构建清单无效")
    entries = {}
    # CSS-only sources can produce an empty JS shim alongside real CSS.
    # Never accept an empty script without a corresponding nonempty stylesheet.
    empty = {name for name, size in sizes.items() if not size}
    for key, item in manifest.items():
        require(
            isinstance(item, dict) and isinstance(item.get("file"), str), "入口文件无效"
        )
        file = item["file"]
        require(file != MANIFEST and file in paths, "索引引用了未交付文件")
        for field in ("imports", "dynamicImports", "assets", "css"):
            names = item.get(field, [])
            allowed = manifest if field in ("imports", "dynamicImports") else sizes
            require(
                isinstance(names, list)
                and all(
                    isinstance(v, str) and v != MANIFEST and v in allowed for v in names
                ),
                "清单引用未包含的资源或依赖",
            )
        if item.get("isEntry") is True:
            src = item.get("src", key)
            css = item.get("css", [])
            require(
                all(v.endswith(".css") and sizes[v] for v in css),
                "入口样式文件为空或类型不符",
            )
            if css and file.endswith((".js", ".mjs")):
                empty.discard(file)
            require(
                isinstance(src, str)
                and src == key
                and src in plan["inputs"]
                and src not in entries
                and file.endswith((".js", ".mjs", ".css")),
                "构建入口与源文件不一致",
            )
            entries[src] = {"file": file, "css": css}
    require(not empty, "生成了空的前端产物")
    require(sorted(entries) == plan["inputs"], "前端入口缺失")
    return entries


def _check_fresh(out, plan):
    require(
        out.is_dir()
        and not out.is_symlink()
        and all(
            not (out / name).exists() and not (out / name).is_symlink()
            for name in (".vite", plan["assets"])
        ),
        "已有资源目录，未覆盖",
    )


def transfer(raw, out, plan):
    """Stage just generated files, never the directory that also holds Go sources."""
    from .assets import unpack

    _check_fresh(out, plan)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        staged = Path(tmp) / "bundle"
        try:
            files = unpack(raw, staged, require_index=False, vite=True)
            entries = _index(plan, staged, files)
        except (TypeError, RecursionError) as exc:
            raise ValueError("前端构建清单的结构无效") from exc
        _check_fresh(out, plan)
        generated = out / plan["assets"]
        (staged / plan["assets"]).rename(generated)
        try:
            (staged / ".vite").rename(out / ".vite")
        except OSError:
            generated.rename(staged / plan["assets"])
            raise
    return files, entries


def _verify(out, plan, row):
    files = []
    for folder in (".vite", plan["assets"]):
        root = out / folder
        require(root.is_dir() and not root.is_symlink(), "交付目录已变更")
        for p in sorted(root.iterdir()):
            require(not p.is_symlink() and p.is_file(), "交付产物已变更")
            data = p.read_bytes()
            files.append(
                {
                    "path": p.relative_to(out).as_posix(),
                    "size": len(data),
                    "sha256": sha256(data).hexdigest(),
                }
            )
    require(
        files == row["files"] and _index(plan, out, files) == row["entries"],
        "构建产物与本轮回执不符",
    )


def prepare(sb, plan, image):
    """Reject stale or manually supplied declarations before any build starts."""
    backend = _path(sb.root, plan["module"])
    require(
        plan == declare(sb.root, backend, plan["entry"], sb.project["workdirs"])
        and image
        and image == sb.project["runners"].get(plan["runner"]),
        "前端交付声明或依赖已改变",
    )
    out = _path(sb.root, plan["output"])
    _check_fresh(out, plan)


def supply(sb, backend, entry):
    """Share one verified build between listener retries in the same lease."""
    from .assets import frontend_assets

    plan = declare(sb.root, backend, entry, sb.project.get("workdirs", {}))
    if not plan:
        return
    image = sb.project["runners"].get(plan["runner"])
    if not image:
        sb.issues.append("Go 服务前端构建依赖未就绪")
        return
    rows = [
        r
        for r in sb.info.get("static_builds", [])
        if r.get("go_vite") == plan and r.get("image") == image
    ]
    if not rows:
        if not frontend_assets(sb, plan["workdir"], image, go_vite=plan):
            return
        rows = [sb.info["static_builds"][-1]]
    require(len(rows) == 1, "同一服务有多个前端构建回执")
    row = rows[0]
    if row.get("state") != "ready":
        return
    require(
        row.get("output") == plan["output"]
        and row.get("phase") == "delivered"
        and type(row.get("exit_code")) is int
        and row["exit_code"] == 0
        and row.get("go_vite") == plan
        and row.get("image") == image,
        "构建回执与服务声明不符",
    )
    _verify(_path(sb.root, plan["output"]), plan, row)
    listing = "".join(name + "\n" for name in sorted(f["path"] for f in row["files"]))
    return {
        "tag": plan["tag"],
        "build": digest(row),
        "output": plan["output"],
        "expected_embed_sha256": sha256(listing.encode()).hexdigest(),
    }


def check_command(receipt):
    """A tagged executable may launch only if it consumes this actual bundle.

    go list is the compiler's own view of the selected, non-test dependency set.
    A syntactically valid but unused package cannot satisfy this comparison.
    """
    if not receipt:
        return ""
    folder = receipt["output"]
    require(
        folder == "." or re.fullmatch(NAME + r"(?:/" + NAME + r")*", folder),
        "Go 资源包目录不合法",
    )
    require(
        re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", receipt["tag"])
        and re.fullmatch(r"[a-f0-9]{64}", receipt["expected_embed_sha256"]),
        "Go 资源编译约束不合法",
    )
    location = (PurePosixPath("/source") / folder).as_posix()
    template = '{{if eq .Dir "' + location + '"}}{{join .EmbedFiles "\\n"}}{{end}}'
    return (
        "go list -mod=readonly -deps -tags "
        + receipt["tag"]
        + " -f "
        + shlex.quote(template)
        + ' "$1" >/tmp/.yz-embed 2>>/tmp/.yz-compile && '
        + "echo '"
        + receipt["expected_embed_sha256"]
        + "  /tmp/.yz-embed' | sha256sum -c - >>/tmp/.yz-compile 2>&1 && "
    )
