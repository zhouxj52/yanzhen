"""Restore a declared development service in the existing disposable runner.

The planner selects declarations. Neither the command nor its arguments can
come from the model. Never pass a repository script to a shell.
"""

import hashlib
import json
import re
from pathlib import Path

from ..verifyagent.schema import digest
from .exploration import safe
from .formats import require

# BEGIN WEB ENTRY GRAMMAR
WEB_ENTRY_LOCKS = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
WEB_ENTRY_IGNORED = {
    "benchmarks",
    "dist",
    "build",
    "vendor",
    "node_modules",
    "coverage",
    "e2e",
    "test",
    "tests",
    "testdata",
    "examples",
    "samples",
    "example",
    "fixtures",
    "docs",
    "demos",
    "demo",
    "playground",
    "scripts",
    "stories",
}


def web_entry_path(name):
    return bool(
        type(name) is str
        and re.fullmatch(r"(?:[\w][\w.-]*/)*[\w][\w.-]*", name)
        and not WEB_ENTRY_IGNORED.intersection(x.lower() for x in name.split("/"))
    )


def web_entry_file(root, path):
    if not web_entry_path(path):
        raise ValueError("入口超出快照范围")
    f = root / path
    if not f.is_file() or f.is_symlink() or f.resolve(strict=True) != f:
        raise ValueError("声明文件不是当前快照中的普通文件")
    return f.read_bytes()


def web_entry_object(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("重复的包声明")
    return value


def web_entry_chain(scripts, key):
    seen = []
    while key in scripts and key not in seen:
        if "pre" + key in scripts or "post" + key in scripts:
            return
        seen.append(key)
        cmd = scripts[key]
        if not isinstance(cmd, str):
            return
        alias = re.fullmatch(
            r"(?:npm run|pnpm(?: run)?|yarn(?: run)?|node --run) ([a-z][a-z0-9:_-]*)",
            cmd,
        )
        if not alias:
            return seen, cmd
        key = alias[1]


def web_entry_script(pkg, key):
    deps = {
        k
        for group in ("dependencies", "devDependencies")
        for k, v in pkg.get(group, {}).items()
        if isinstance(v, str) and v
    }
    chain = web_entry_chain(pkg.get("scripts", {}), key)
    if not chain:
        return
    names, cmd = chain
    port = 3000
    next_app = re.fullmatch(
        r"next dev(?: (--turbo|--turbopack|--webpack))?(?: (?:-p |--port[ =])([1-9][0-9]{3,4}))?",
        cmd,
    )
    if next_app and {"next", "react", "react-dom"} <= deps:
        port = int(next_app[2] or port)
        if 1024 <= port <= 65535:
            args = [
                "next",
                "dev",
                *([next_app[1]] if next_app[1] else []),
                "--hostname",
                "0.0.0.0",
                "--port",
                str(port),
            ]
            return names, "next-dev", args, port
        return
    if "tsx" not in deps:
        return
    source = re.fullmatch(
        r"(tsx(?: watch)?|node --import[ =]tsx) (?:\./)?((?:[\w.-]+/)*[\w.-]+\.(?:ts|mts|cts))",
        cmd,
    )
    if not source or not web_entry_path(source[2]):
        return
    return names, "ts-service", ["node", "--import=tsx", "./" + source[2]], None


def web_entry_option(root, directory, key, *, stateful=False):
    if key not in ("start", "dev", "serve", "start:dev", "dev:server", "start:server"):
        return
    if directory != "." and not web_entry_path(directory):
        return
    root = root.resolve(strict=True)
    member = Path(directory)
    files = {}

    def take(path):
        rel = path.as_posix()
        content = web_entry_file(root, rel)
        files[rel] = hashlib.sha256(content).hexdigest()
        return content

    package = json.loads(
        take(member / "package.json"), object_pairs_hook=web_entry_object
    )
    logical = web_entry_script(package, key)
    if stateful and not logical:
        link = web_entry_chain(package.get("scripts", {}), key)
        if link:
            entry = re.fullmatch(
                r"node (?:\./)?((?:[\w.-]+/)*[\w.-]+\.(?:js|mjs|cjs))", link[1]
            )
            if entry and web_entry_path(entry[1]):
                logical = link[0], "node-service", ["node", "./" + entry[1]], None
    if not logical:
        return
    names, runtime, argv, port = logical
    if not stateful and "db:init" in package["scripts"]:
        # A separate installation plan is needed. Never implicitly skip or run it.
        return
    if runtime == "next-dev":
        choices = sorted(
            name + "/" + leaf + "." + ext
            for name, leaf in (
                ("src/app", "layout"),
                ("app", "layout"),
                ("src/pages", "index"),
                ("pages", "index"),
            )
            for ext in ("js", "ts", "tsx", "jsx")
            if (root / member / name / (leaf + "." + ext)).is_file()
        )
        if not choices:
            return
        for item in choices:
            take(member / item)
    else:
        data = take(member / argv[-1]).decode("utf-8-sig")
        if not re.search(r"\bprocess\.env\.PORT\b", data) or not re.search(
            r"\.listen\s*\(", data
        ):
            return
        port = 8080
    # Only consider a lock at the declaring package or an explicitly locked npm member.
    local = [n for n in WEB_ENTRY_LOCKS if (root / member / n).exists()]
    if len(local) > 1:
        return
    installation = member
    if directory != ".":
        for ancestor in member.parents:
            if not (root / ancestor / "package.json").is_file():
                continue
            parent = json.loads(
                web_entry_file(root, (ancestor / "package.json").as_posix()),
                object_pairs_hook=web_entry_object,
            )
            if (
                parent.get("workspaces")
                or (root / ancestor / "pnpm-workspace.yaml").exists()
            ):
                if local or ancestor != Path(".") or not parent.get("workspaces"):
                    return
                local = [n for n in WEB_ENTRY_LOCKS if (root / n).exists()]
                if (
                    local != ["package-lock.json"]
                    or directory
                    not in json.loads(
                        take(Path(local[0])), object_pairs_hook=web_entry_object
                    )["packages"]
                ):
                    return
                take(Path("package.json"))
                installation = ancestor
                break
    if len(local) != 1:
        return
    take(installation / local[0])
    return {
        "kind": "web_entry",
        "protocol": 1,
        "directory": directory,
        "launcher": key,
        "chain": names,
        "runtime": runtime,
        "argv": argv,
        "port": port,
        "installation": installation.as_posix(),
        "lock": local[0],
        "files": files,
        "purpose": "isolated_observation",
        "parity": "unverified",
    }


# END WEB ENTRY GRAMMAR


def options(root):
    from yaml import YAMLError

    from .sandbox import dependency_files

    found = []
    seen = set()
    checked = {}
    for path in sorted(root.rglob("package.json")):
        rel = path.parent.relative_to(root).as_posix()
        if rel != "." and (not web_entry_path(rel) or not safe(rel)):
            continue
        try:
            pkg = json.loads(
                web_entry_file(root.resolve(), path.relative_to(root).as_posix()),
                object_pairs_hook=web_entry_object,
            )
            scripts = pkg.get("scripts", {})
            for key in (
                "start",
                "dev",
                "serve",
                "start:dev",
                "dev:server",
                "start:server",
            ):
                if key not in scripts or not web_entry_script(pkg, key):
                    continue
                item = web_entry_option(root, rel, key)
                if not item or not safe(str(item)):
                    continue
                identity = digest([rel, item["argv"]])
                if identity in seen:
                    continue
                install = item["installation"]
                if install not in checked:
                    _, materials = dependency_files(root / install, "js")
                    checked[install] = set(materials)
                manifest = (Path(rel).relative_to(install) / "package.json").as_posix()
                if item["lock"] in checked[install] and manifest in checked[install]:
                    seen.add(identity)
                    found.append(item)
        except (
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            OSError,
            AttributeError,
            RecursionError,
            YAMLError,
        ):
            continue
    return found


def run(sb, item, *, frontend=None, probe=None):
    from . import web_state
    from .sandbox import dependency_files, deps

    stateful = item.get("kind") == "web_state"

    def verify():
        expected = (
            web_state.web_state_option(sb.root, item["directory"], item["launcher"])
            if stateful
            else web_entry_option(sb.root, item["directory"], item["launcher"])
        )
        require(
            item == expected,
            "服务脚本、入口文件或依赖声明已经变化",
        )

    verify()
    folder = sb.root / item["installation"]
    _, material = dependency_files(folder, "js")
    prov = sb.project.get("provenance", {})
    image = deps(
        folder,
        "js",
        sb.info["dependencies"],
        public=prov.get("anonymous") is True,
        snapshot=sb.root,
        provenance=prov,
        npm=prov.get("inputs", {}).get("npm", {}).get(item["installation"]),
    )
    verify()
    port = item["port"]
    prepare = (
        'cp -R "/source/$1" /tmp/project; cd /tmp/project; '
        'cmp /deps/package.json package.json; cmp "/deps/$2" "$2"; '
    )
    if item["lock"] == "package-lock.json":
        from .npm_workspace import mount_script

        prepare += mount_script(material)
    else:
        prepare += "test ! -e node_modules; cp -R /deps/node_modules .; "
    prepare += 'cd "/tmp/project/$3"; shift 3; '
    member = Path(item["directory"]).relative_to(item["installation"]).as_posix()
    assignment = (
        web_state.initialize(sb, item, image, prepare, member, verify)
        if stateful
        else {}
    )
    if item["runtime"] == "next-dev":
        # Ask Node for the exact in-tree package. No inherited bin paths, npm
        # lifecycle hooks, npx downloads, or script evaluation.
        prepare += 'test "$1" = next; shift; file=$(node -p \'require.resolve("next/dist/bin/next")\'); exec node "$file" "$@"'
    else:
        prepare += 'test "$1" = node; shift; exec node "$@"'
    args = [
        "-ec",
        prepare,
        "app",
        item["installation"],
        item["lock"],
        member,
        *item["argv"],
    ]
    sb.start(
        "application",
        image,
        args,
        env={
            "PORT": str(port),
            "HOST": "0.0.0.0",
            "BROWSER": "none",
            "NEXT_TELEMETRY_DISABLED": "1",
            "NO_UPDATE_NOTIFIER": "1",
            "npm_config_offline": "true",
            "CI": "true",
            **assignment,
        },
        source=True,
        entry="/bin/sh",
    )
    sb.info["services"][-1].update(
        entry=" ".join(item["argv"]),
        port=port,
        workdir=item["directory"],
        declaration=digest(item),
        mode=item["runtime"],
        parity="unverified",
    )
    sb.primary = ("application", port)
    if frontend:
        from .frontend_pair import launch_ui

        launch_ui(sb, frontend)
        sb.gateway(observed_api=probe)
    else:
        sb.gateway()
    processes = sb.liveness()
    row = sb.info["recovery"][-1]
    row["processes"] = processes
    names = {"application", "yz-edge"}
    if frontend:
        names.add("paired-ui")
        require(
            sb.info["ready"].get("ui") == "paired-ui"
            and not sb.info["ready"].get("partial"),
            "组合启动未同时核实界面和后端",
        )
    if stateful:
        names.update(x["service"] for x in item["providers"])
        web_state.after_start(sb, item)
    require(
        len(processes) == len(names)
        and {k["service"] for k in processes} == names
        and all(
            x.get("running") is True
            and x.get("oom") is False
            and x.get("exit_code") == 0
            for x in processes
        )
        and sb.info.get("ready", {}).get("application") == "application",
        "服务监听或网关状态不足",
    )
    sb.info["warnings"].append("按项目脚本在隔离环境启动，未核对生产发布形态")
