"""Static runtime selection. Repository manifests are data, never executable recipes."""

import re
import tomllib
from datetime import UTC

from packaging.specifiers import SpecifierSet

from .formats import require


def text(p):
    return p.read_text(errors="replace") if p.is_file() else ""


def settings_module(root):
    body = text(root / "manage.py")
    if not re.search(
        r"from\s+django\.core\.management\s+import\s+execute_from_command_line", body
    ):
        return
    name = r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+"
    direct = re.search(
        r"""['"]DJANGO_SETTINGS_MODULE['"]\s*,\s*['"](""" + name + r""")['"]""", body
    )
    if direct:
        return direct[1]
    options = set()
    for p in [
        root / ".devcontainer.json",
        root / ".devcontainer/devcontainer.json",
        root / "pytest.ini",
        root / "pyproject.toml",
        root / "tox.ini",
        root / ".env.example",
        root / ".env.sample",
        *root.glob("*/wsgi.py"),
        *root.glob("*/asgi.py"),
    ]:
        for module in re.findall(
            r"""['"]?\bDJANGO_SETTINGS_MODULE['"]?\s*[:,=]\s*['"]?("""
            + name
            + r""")(?=['"\s,]|$)""",
            text(p),
        ):
            path = root.joinpath(*module.split("."))
            if path.with_suffix(".py").is_file() or (path / "__init__.py").is_file():
                options.add(module)
    if len(options) == 1:
        return next(iter(options))
    if not options:
        options = {
            p.parent.name + ".settings"
            for p in root.glob("*/settings.py")
            if (p.parent / "wsgi.py").exists() and p.parent.name.isidentifier()
        }
        if len(options) == 1:
            return next(iter(options))


def python_tag(root):
    spec = (
        tomllib.loads(text(root / "pyproject.toml"))
        .get("project", {})
        .get("requires-python")
    )
    if spec:
        allowed = SpecifierSet(spec)
        for minor in (12, 13, 14, 15, 11, 10, 9):
            if any(allowed.contains(f"3.{minor}.{i}") for i in range(32)):
                return f"3.{minor}"
        raise ValueError("声明的 Python 版本没有受支持的基础镜像")
    return "3.12"


def go_tag(mod):
    m = re.search(rb"(?m)^go\s+1\.(\d+)(?:\.\d+)?\s*$", mod)
    return (
        "golang:1." + str(max(26, int(m[1]))) + "-alpine" if m else "golang:1.26-alpine"
    )


def container_recipes(root):
    """Collect declarations only, never execute the repository's build commands."""
    main = [root / "Dockerfile", root / "Containerfile"]
    for folder in ("scripts", "build", "docker", "deploy", "packaging", "containers"):
        parent = root / folder
        if not parent.is_dir() or parent.is_symlink():
            continue
        for p in sorted(parent.rglob("*")):
            if (
                p.is_file()
                and not p.is_symlink()
                and re.fullmatch(
                    r"(?i)(?:Dockerfile|Containerfile)(?:\.[a-z0-9_-]+)?", p.name
                )
                and not {
                    "test",
                    "fixtures",
                    "node_modules",
                    "examples",
                    "vendor",
                    "testdata",
                    "tests",
                }.intersection(p.relative_to(root).parts)
                and not any(
                    (root / q / "go.mod").is_file()
                    for q in p.relative_to(root).parents
                    if str(q) != "."
                )
            ):
                main.append(p)
    return [p for p in main if p.is_file() and not p.is_symlink()]


def final_stage(recipe):
    # Do not expand variables or commands via a shell. A different build stage
    # may publish its own listener unrelated to the runtime image.
    return re.split(r"(?im)^[ \t]*FROM[ \t]+[^\n]*", text(recipe))[-1].splitlines()


def port_hints(root):
    options = set()
    for path in container_recipes(root):
        constants = {}
        for line in final_stage(path):
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            key, value = parts
            if key.upper() in {"ARG", "ENV"}:
                # Only a single plain literal is authoritative. Shadowing by
                # an expression or an ambiguous assignment invalidates it.
                for name in re.findall(
                    r"(?:^|\s)([A-Za-z_][A-Za-z_0-9]*)(?==|\s|$)", value
                ):
                    constants.pop(name, None)
                literal = re.fullmatch(
                    r"""([A-Za-z_]\w*)(?:=|\s+)(["']?)([0-9]{1,5})\2""", value
                )
                if literal:
                    constants[literal[1]] = literal[3]
            elif key.upper() == "EXPOSE":
                for field in value.split("#", 1)[0].split():
                    token = field.removesuffix("/tcp")
                    variable = re.fullmatch(r"\$(?:\{(\w+)\}|(\w+))", token)
                    if variable:
                        token = constants.get(variable[1] or variable[2], "")
                    if (
                        re.fullmatch("[0-9]{1,5}", token)
                        and 1024 <= int(token) <= 65535
                    ):
                        options.add(int(token))
    return sorted(options)


def service_command(folder):
    """Use only a single literal server verb in an exec-form command."""
    import json

    commands = set()
    for file in container_recipes(folder):
        for line in final_stage(file):
            match = re.fullmatch(r"(?i)\s*CMD\s+(.+)", line)
            if not match:
                continue
            try:
                args = json.loads(match[1])
            except ValueError:
                return []
            if args not in (["web"], ["serve"], ["server"]):
                return []
            commands.add(args[0])
    return sorted(commands) if len(commands) == 1 else []


def diagnostic(data):
    logs = data.decode(errors="replace")
    for pattern, key in [
        (r"\b([A-Za-z0-9][A-Za-z0-9_.-]*==[0-9][A-Za-z0-9.+-]*) has no usable wheels\b", "缺少可安装发行包"),
        (r"Hash mismatch for|DO NOT MATCH THE HASHES", "依赖摘要与锁文件不符"),
        (
            r"(?:No matching distribution found for |Could not find a version that satisfies the requirement )([a-zA-Z0-9_.=~!*<>+-]+)",
            "缺少可安装发行包",
        ),
        (r"go\.mod requires go >= ([0-9.]+)", "Go 最低版本"),
        (r"npm error code ([A-Z_0-9]+)", "npm"),
        (
            r"(?:Could not resolve|Temporary failure resolving|no such host|i/o timeout|TLS handshake timeout|Connection reset|unexpected EOF|failed to fetch|certificate verify failed|network is unreachable|Read timed out|connection timed out|TLS connection|proxyconnect|connection refused|502 Bad Gateway|403 Forbidden)",
            "网络或依赖源请求失败",
        ),
        (
            r"(?:TimeoutError|aborted due to timeout|ERR_PNPM_FETCH|ECONNRESET)",
            "软件包传输超时或中断",
        ),
        (
            r"(?:Cannot find module|MODULE_NOT_FOUND|Could not locate module|Module not found|Cannot resolve module)",
            "依赖或内部模块未解析",
        ),
        (r"(?:No space left on device|out of memory)", "资源不足"),
        (r"(?:ResolutionImpossible|conflicting dependencies)", "依赖冲突"),
        (
            r"(?:failed to resolve source metadata|failed to resolve reference)",
            "基础镜像不可用",
        ),
    ]:
        m = re.search(pattern, logs, re.IGNORECASE)
        if m:
            return key + (" " + m[1][:90] if m.groups() else "")
    return "未归类的构建错误"


def npm_program(scripts, key):
    """Expand only local, argument-free aliases, never an arbitrary shell expression."""
    seen = set()
    while key in scripts and key not in seen:
        seen.add(key)
        line = scripts[key]
        if not isinstance(line, str):
            return ""
        alias = re.fullmatch(r"(?:node --run|npm run|pnpm run) ([\w:-]+)", line)
        if not alias:
            return line
        key = alias[1]
    return ""


def go_program(folder):
    for go in folder.glob("*.go"):
        if go.name.endswith("_test.go"):
            continue
        body = text(go)
        if (
            re.search(
                r"(?m)^[ \t]*package[ \t]+main[ \t]*(?://[^\n]*|/\*[^\n]*?\*/[ \t]*)?$",
                body,
            )
            and re.search(r"(?m)^[ \t]*func\s+main\s*\(\s*\)\s*\{", body)
            and not re.search(r"(?m)^//go:build\s+(?:ignore|tools)\s*$", body)
        ):
            return True
    return False


def go_web_args(folder):
    """Require a declared web subcommand and an explicit server action."""
    commands = set()
    for file in folder.glob("*.go"):
        if file.name.endswith("_test.go"):
            continue
        for m in re.finditer(
            r'(?s)\b(?:cli\.Command|cobra\.Command)\s*\{\s*(?:Name|Use):\s*"(web|serve|server)"\s*,(.{1,240})',
            text(file),
        ):
            if re.search(
                r"(?i)\b(?:web|api|http)\b.{0,50}\b(?:server|interface)\b|\b(?:start|serve|run)\w*\b.{0,40}\b(?:web|http|server)\b",
                m[2],
            ):
                commands.add(m[1])
    return sorted(commands) if len(commands) == 1 else []


def node_literal_port(body):
    """Use a static listener literal, never a string, comment or computed expression."""
    if ".listen" not in body or not re.search(
        r"\b(?:app|server|http|api)\.listen\s*\(", body
    ):
        return None
    import esprima

    try:
        tok = esprima.tokenize(body)
    except (esprima.Error, ValueError, TypeError, IndexError, RecursionError):
        return None
    values = [t.value for t in tok]
    listeners = [
        i for i in range(len(tok) - 4) if values[i : i + 3] == [".", "listen", "("]
    ]
    if len(listeners) != 1:
        return None
    i = listeners[0] + 3
    if values[i + 1] not in (",", ")"):
        return None
    if tok[i].type == "Numeric":
        value = values[i]
    elif tok[i].type == "Identifier":
        keys = [
            j for j in range(len(tok) - 4) if values[j + 1 : j + 3] == [values[i], "="]
        ]
        if len(keys) != 1:
            return None
        j = keys[0]
        if (
            j >= i
            or values[j] != "const"
            or tok[j + 3].type != "Numeric"
            or values[j + 4] != ";"
        ):
            return None
        value = values[j + 3]
    else:
        return None
    if re.fullmatch("[0-9]{4,5}", value) and 1024 <= int(value) <= 65535:
        return int(value)


def node_entry(path, pkg):
    scripts = pkg.get("scripts", {})
    simple = r"((?:[\w-]+/)*[\w-]+\.(?:js|mjs|cjs))"
    start = npm_program(scripts, "start")
    loader = []
    if start.startswith("node --import=tsx ") and any(
        "tsx" in pkg.get(k, {}) for k in ("dependencies", "devDependencies")
    ):
        loader = ["--import=tsx"]
        start = start.replace("--import=tsx ", "", 1)
    match = re.fullmatch(r"(?:node|nodemon) (?:\./)?" + simple, start)
    file = (
        match[1]
        if match
        else pkg.get("main")
        if scripts.get("start") == "nodemon"
        else None
    )
    if not file or not re.fullmatch(simple, file) or not (path / file).is_file():
        return
    body = text(path / file)
    for module in re.findall(
        r"""(?:require\(|from\s+)['"]\./([\w-]+)(?:\.js)?['"]""", body
    ):
        body += "\n" + text((path / file).parent / (module + ".js"))
    if not (
        re.search(r"process\.env\.PORT\b", body)
        or node_literal_port(text(path / file))
        or ("sails" in pkg.get("dependencies", {}) and "sails.lift(" in body)
    ):
        return
    init = re.fullmatch(r"node (?:\./)?" + simple, scripts.get("db:init", ""))
    if "db:init" in scripts:
        require(init and (path / init[1]).is_file(), "数据库初始化命令未能安全解析")
    return file, init[1] if init else "", loader


def link_flags(root, provenance):
    """Restrict link variables to version fields explicitly declared by a Go build."""
    from datetime import datetime

    sha = provenance.get("commit", "")
    timestamp = provenance.get("committed_at")
    module = re.search(r"(?m)^module ([\w./-]+)$", text(root / "go.mod"))
    if not module or not re.fullmatch("[a-f0-9]{40}", sha) or not timestamp:
        return {}
    dt = datetime.fromtimestamp(timestamp, UTC)
    # Interpret the project's declared calendar date tokens, never run scripts.
    docs = [root / "Makefile", *root.glob("scripts/*.sh"), *root.glob("build/*.sh")]
    date = None
    for f in docs:
        body = text(f)
        fmt = re.search(r"(%[yY][.-]%m)([. -])%d", body)
        suffix = re.search(
            r"printf\s+['\"]%s([.+-][A-Za-z0-9.-]+)%s.*?\$\{\w+:0:(\d{1,2})\}", body
        )
        if not fmt or not suffix or not 4 <= int(suffix[2]) <= 40:
            continue
        separator = fmt[2]
        if separator == " ":
            join = re.search(r"\$\w+([.-])\$\{\w+#0\}", body)
            if not join:
                continue
            separator = join[1]
        day = str(dt.day) if "#0}" in body else dt.strftime("%d")
        date = dt.strftime(fmt[1]) + separator + day + suffix[1] + sha[: int(suffix[2])]
        break
    values = {}
    for f in [root / "Dockerfile", root / "Makefile", *root.glob("*/Dockerfile")]:
        for sym, key in re.findall(
            r"-X\s+([\w./-]+\.(?:Version|Commit|version|commit))=\$\{?(VERSION|COMMIT)\b",
            text(f),
        ):
            if not sym.startswith(module[1] + "/") or ".." in sym:
                continue
            if key == "COMMIT":
                values[sym] = sha
            elif date:
                values[sym] = date
    return values


def go_container_root(root, module, entries):
    """Bind a parent container only when a single binary and module agree.

    Root recipes may describe another service. Do not inherit container ENV,
    use startup shell commands, or choose between conflicting candidates.
    """
    import json

    if root == module or len(entries) != 1 or container_recipes(module):
        return module
    if not module.is_relative_to(
        root
    ) or module.resolve() != root.resolve() / module.relative_to(root):
        return module
    modules = [
        p
        for p in root.rglob("go.mod")
        if not (
            {"vendor", "node_modules", "testdata", "examples", "fixtures"}
            & set(p.relative_to(root).parts)
        )
    ]
    if modules != [module / "go.mod"] or modules[0].is_symlink():
        return module
    declaration = re.search(r"(?m)^module[ \t]+([\w./-]+)[ \t]*$", text(modules[0]))
    if not declaration:
        return module
    name = declaration[1].split("/")[-1]
    if not re.fullmatch(r"[a-zA-Z0-9][\w.-]*", name) or (
        entries[0] != module and entries[0].name != name
    ):
        return module
    recipes = container_recipes(root)
    if len(recipes) != 1 or recipes[0].parent != root:
        return module
    body = text(recipes[0]).replace(chr(92) + chr(10), " ")
    if len(re.findall(r"(?im)^[ \t]*FROM[ \t]+", body)) != 1:
        return module
    starts = re.findall(r"(?im)^[ \t]*(?:CMD|ENTRYPOINT)[ \t]+([^\n]+)", body)
    if len(starts) != 1:
        return module
    try:
        command = json.loads(starts[0])
    except ValueError:
        return module
    if command not in ([name], ["./" + name], ["/usr/local/bin/" + name], ["/" + name]):
        return module
    ports = port_hints(root)
    exposed = re.findall(r"(?im)^[ \t]*EXPOSE[ \t]+([^#\n]+)", body)
    if (
        len(ports) != 1
        or len(exposed) != 1
        or exposed[0].strip() not in {str(ports[0]), str(ports[0]) + "/tcp"}
    ):
        return module
    return root
