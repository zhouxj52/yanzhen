"""Resolve declared tools and materialise only verified, isolated build inputs."""

from __future__ import annotations

import hashlib
import re
import shlex
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from .formats import require


def npm_options(data):
    """Parse literal build booleans only. Never copy npmrc or interpolate secrets."""
    values = {}
    for line in data.decode("utf-8-sig", errors="replace").splitlines():
        m = re.fullmatch(
            r"\s*(legacy-peer-deps|install-links|strict-peer-deps)\s*=\s*(true|false)\s*",
            line,
        )
        if m:
            if m[1] in values and values[m[1]] != (m[2] == "true"):
                return {}
            values[m[1]] = m[2] == "true"
    return values



def archive_references(files):
    """Only explicit, package-relative archive reads in Go tests are fixture declarations."""
    import posixpath
    found = {}
    pattern = re.compile(rb'(?<![\w.])(?:os\.(?:ReadFile|Open)|ioutil\.ReadFile|zip\.OpenReader)'
                         rb'\(\s*(["\x60])([\w. /-]+\.zip)\1\s*\)')
    for name, content in files.items():
        if not name.endswith("_test.go"):
            continue
        for line in content.splitlines():
            if line.lstrip().startswith((b"//", b"/*", b"*")):
                continue
            for match in pattern.finditer(line.split(b"//", 1)[0]):
                rel = match[2].decode("ascii")
                path = posixpath.normpath(posixpath.join(posixpath.dirname(name), rel))
                if not path.startswith(("/", "../")):
                    found.setdefault(path, set()).add(name)
    return {k: sorted(v) for k, v in found.items()}


def inventory(root, raw, files, public):
    from ..verifyagent.projects import SKIP, excluded, relative_name

    omitted, restored, modes, seen = [], [], [], set()
    references = archive_references(files) if public else {}
    normalized = []
    links = []
    npm = {}
    for row in raw.split("\0"):
        if not row:
            continue
        meta, name = row.split("\t", 1)
        mode, _, oid = meta.split()
        name = relative_name(name)
        require(name not in seen, "Git 路径重复")
        seen.add(name)
        path = root / name
        if mode not in ("100644", "100755"):
            require(name not in files, "链接或子模块混入快照")
            if public and mode == "120000":
                links.append((name,oid))
            omitted.append(
                dict(path=name, reason="link" if mode == "120000" else "submodule")
            )
            continue
        # Only the anonymous public acquisition path may restore committed test data.
        folders = {p.lower() for p in Path(name).parts[:-1]}
        fixture = (
            public
            and name.endswith((".pem", ".zip"))
            and (folders & {"tests", "test", "testdata", "fixtures", "__tests__"} or name in references)
            and not folders & SKIP
            and not excluded(name[:-4] + ".txt")
        )
        if (
            public
            and path.name == ".npmrc"
            and not folders & SKIP
            and (path.parent / "package-lock.json").is_file()
            and path.is_file()
            and not path.is_symlink()
            and path.resolve().is_relative_to(root.resolve())
        ):
            data = path.read_bytes()
            blob = hashlib.sha1(
                b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
            ).hexdigest()
            require(blob == oid, "npm 安装选项与 Git 对象不一致")
            options = npm_options(data)
            if options:
                npm[str(Path(name).parent)] = dict(oid=oid, options=options)
        # A sensitive *filename* is excluded at intake. A same-named package
        # directory may contain ordinary public source. Restore only source
        # files in this precise situation, never private or untracked data.
        module_source = (
            public and "credentials" in folders and not (folders & SKIP)
            and not excluded(name)
            and all(not excluded(part) or part.lower() == "credentials" for part in Path(name).parts[:-1])
            and Path(name).suffix.lower() in {".go", ".java", ".py", ".ts", ".js", ".rs", ".php", ".cs", ".kt"}
            and path.is_file() and not path.is_symlink()
        )
        if name not in files and not fixture and not module_source:
            omitted.append(
                dict(path=name, reason="policy" if excluded(name) else "missing")
            )
            continue
        require(
            not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
            "快照路径不一致",
        )
        data = files[name] if name in files else path.read_bytes()
        blob = hashlib.sha1(
            b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
        ).hexdigest()
        if blob != oid and b"\r\n" in data:
            # Respect checkout EOL filters only when the complete canonical blob matches.
            canonical = data.replace(b"\r\n", b"\n")
            blob = hashlib.sha1(
                b"blob " + str(len(canonical)).encode() + b"\0" + canonical,
                usedforsecurity=False,
            ).hexdigest()
            if blob == oid:
                normalized.append(
                    dict(
                        path=name,
                        oid=oid,
                        checkout_sha256=hashlib.sha256(data).hexdigest(),
                    )
                )
                data = canonical
                if name in files:
                    files[name] = canonical
        require(blob == oid, "检出内容与 Git 对象不一致")
        if name not in files and module_source:
            files[name] = data
        if name not in files:
            if name.endswith(".zip"):
                # A test fixture remains opaque. Never extract on the host.
                if not data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
                    omitted.append(dict(path=name, reason="policy"))
                    continue
            elif not (
                re.search(
                    rb"^-----BEGIN (?:CERTIFICATE|(?:RSA )?PUBLIC KEY)-----", data
                )
                and b"PRIVATE KEY" not in data
            ) and not (
                "testdata" in folders
                and (path.parent / "cert.pem").is_file()
                and not (path.parent / "cert.pem").is_symlink()
                and (path.parent / "cert.pem")
                .read_bytes()
                .startswith(b"-----BEGIN CERTIFICATE-----")
                and path.name == "key.pem"
                and data.startswith(b"-----BEGIN ")
                and b"PRIVATE KEY-----" in data[:80]
            ):
                omitted.append(dict(path=name, reason="policy"))
                continue
            files[name] = data
            restored.append(dict(path=name, oid=oid))
            if name in references:
                restored[-1].update(referenced_by=references[name], sha256=hashlib.sha256(data).hexdigest())
        if mode == "100755":
            modes.append(name)
    require(
        set(files) <= seen and len(files) + len(omitted) == len(seen), "源码清单未闭合"
    )
    from .git_links import capture
    internal = capture(root, links, files, omitted)
    return dict(
        **({"internal_links": internal} if internal else {}),
        git_entries=len(seen),
        matched=len(files),
        omitted=omitted,
        fixtures=restored,
        eol=normalized,
        npm=npm,
        executable=modes,
    )


def poetry(root):
    spec = (
        tomllib.loads((root / "pyproject.toml").read_text())
        if (root / "pyproject.toml").is_file()
        else {}
    )
    declared = spec.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if not declared or not (root / "poetry.lock").is_file():
        return []
    pkgs = tomllib.loads((root / "poetry.lock").read_text()).get("package", [])
    locked = {}
    for pkg in pkgs:
        if pkg.get("category", "main") != "main" or "main" not in pkg.get(
            "groups", ["main"]
        ):
            continue
        if pkg.get("source"):
            raise ValueError("Poetry 非公共来源需单独复核")
        name = canonicalize_name(pkg["name"], validate=True)
        version = str(Version(pkg["version"]))
        locked.setdefault(name, set()).add(version)
    lines = []
    for key, value in declared.items():
        if key == "python":
            continue
        if isinstance(value, dict):
            require(
                not set(value)
                - {
                    "version",
                    "extras",
                    "optional",
                    "markers",
                    "python",
                    "allow-prereleases",
                },
                "Poetry 依赖来源未支持",
            )
            if value.get("optional"):
                continue
        extra = value.get("extras", []) if isinstance(value, dict) else []
        name = canonicalize_name(key, validate=True)
        require(len(locked.get(name, ())) == 1, "Poetry 版本无法唯一解析 " + name)
        text = (
            name
            + ("[" + ",".join(extra) + "]" if extra else "")
            + "=="
            + next(iter(locked[name]))
        )
        if isinstance(value, dict) and value.get("markers"):
            text += "; " + value["markers"]
        require(
            "\n" not in text and "\r" not in text and not Requirement(text).url,
            "非法依赖",
        )
        lines.append(text)
    return lines


def npm_entry(table, k):
    entry = table[k]
    if entry.get("link") or not k.startswith("node_modules/") or ".." in Path(k).parts:
        return False
    if entry.get("inBundle") is True and not (
        "resolved" in entry or "integrity" in entry
    ):
        parent = k
        while "/node_modules/" in parent:
            parent = parent.rsplit("/node_modules/", 1)[0]
            p = table.get(parent, {})
            if p.get("bundleDependencies") and not p.get("inBundle"):
                return npm_entry(table, parent)
        return False
    return bool(
        (
            str(entry.get("resolved", "")).startswith("https://registry.npmjs.org/")
            or (
                re.fullmatch(
                    r"https://github\.com/[\w.-]+/[\w.-]+/tarball/[\w.-]+",
                    str(entry.get("resolved", "")),
                )
                and re.fullmatch(
                    r"sha(?:256|384|512)-[\w+/=]+", str(entry.get("integrity", ""))
                )
            )
        )
        and entry.get("integrity")
    )



def node_imports(files):
    """Select real node:test files, independently from test suites in other packages."""
    pattern = re.compile(rb"""(?m)^\s*(?:import\s+(?:[^;\n]+\s+from\s+)?|(?:(?:var|let|const)\s+[^;\n=]+\s*=\s*)?require\s*\(\s*)['"]node:test['"]""")
    return sorted(k for k, raw in files.items()
                  if re.search(r"(?:^|/)(?:[^/]+\.(?:spec|test)|test(?:-[^/]+)?)\.(?:js|mjs|cjs)$", k)
                  and not set(Path(k).parts) & {"vendor", "node_modules", "dist", "build"}
                  and pattern.search(raw))


def js_unit(scripts):
    """A named unit suite may be the only local test when E2E has its own script."""
    if not isinstance(scripts, dict):
        return
    if scripts.get("test"):
        return js_test(scripts["test"])
    candidates = [scripts[k] for k in ("test:unit", "unit", "unit:test") if scripts.get(k)]
    if len(candidates) == 1:
        return js_test(candidates[0])


def js_test(raw):
    if not isinstance(raw, str):
        return None
    words = shlex.split(raw)
    if not words or words[0] not in {"mocha", "jest", "vitest", "tap"}:
        return None
    tool = words.pop(0)
    args = []
    while words:
        v = words.pop(0)
        if v in ("--reporter", "-R") and words:
            if not re.fullmatch(r"[\w-]+", words.pop(0)):
                return None
        elif v == "--dir" and tool == "vitest" and words:
            directory = words.pop(0)
            if (not re.fullmatch(r"(?:\./)?[\w][\w./-]*", directory)
                    or ".." in Path(directory).parts):
                return None
            args.extend([v, directory])
        elif v == "run" and tool == "vitest":
            continue
        elif v in ("--recursive", "--ci", "--runInBand", "--exit") or (
            not v.startswith(("-", "/"))
            and ".." not in Path(v).parts
            and re.fullmatch(r"[\w.*?/-]+", v)
        ):
            args.append(v)
        else:
            return None
    return tool, args


def entry(path, command):
    """Parse, never evaluate, a Python module start declaration."""
    if not command and (path / "Dockerfile").is_file():
        raw = (path / "Dockerfile").read_text(errors="replace").replace("\\\n", " ")
        m = re.search(r"(?im)^CMD\s+([^\n]+)$", raw)
        if m and not m[1].startswith("["):
            command = shlex.split(m[1])
    cmd = list(command or [])
    migration = False
    if cmd[:2] == ["poetry", "run"]:
        cmd = cmd[2:]
    if cmd[:4] == ["alembic", "upgrade", "head", "&&"]:
        cmd = cmd[4:]
        migration = True
        if cmd[:2] == ["poetry", "run"]:
            cmd = cmd[2:]
    if cmd[:1] != ["uvicorn"]:
        return None
    mod = [
        v
        for v in cmd[1:]
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*", v)
    ]
    if len(mod) != 1:
        return None
    port = "8000"
    for i, v in enumerate(cmd):
        if v.startswith("--port="):
            port = v[7:]
        if v == "--port" and i + 1 < len(cmd):
            port = cmd[i + 1]
    if not port.isdigit():
        raise ValueError("无效 ASGI 端口")
    return ["uvicorn", mod[0], "--port", port] + (
        ["--factory"] if "--factory" in cmd else []
    ), migration


def locked_source(root, missing):
    """A source-only release can be built offline when a lock binds its exact archive."""
    if not (root / "poetry.lock").exists() or not re.fullmatch(
        r"[\w.-]+==[\w.]+", missing
    ):
        return
    name, version = missing.split("==")
    lock = tomllib.loads((root / "poetry.lock").read_text())
    for row in lock["package"]:
        if (
            canonicalize_name(row["name"]) != canonicalize_name(name)
            or row["version"] != version
        ):
            continue
        entries = row.get(
            "files", lock.get("metadata", {}).get("files", {}).get(row["name"], [])
        )
        for item in entries:
            filename = item["file"]
            if (
                re.fullmatch(r"[\w.-]+\.tar\.gz", filename)
                and filename.casefold() == f"{name}-{version}.tar.gz".casefold()
                and re.fullmatch("sha256:[a-f0-9]{64}", item["hash"])
            ):
                return filename, item["hash"][7:]


def offline_build(recipe, archive):
    file, sha = archive
    project = file.split("-")[0]
    fetch = (
        f"https://files.pythonhosted.org/packages/source/{project[0]}/{project}/{file}"
    )
    steps = f"""RUN python -m pip install --only-binary=:all: 'setuptools<81' wheel
ADD --checksum=sha256:{sha} {fetch} /tmp/src/{file}
RUN --network=none python -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /tmp/built /tmp/src/{file}
"""
    return recipe.replace(
        "RUN python -m pip install --only-binary=:all:",
        steps + "RUN python -m pip install --find-links=/tmp/built --only-binary=:all:",
        1,
    )


def flask_entry(root):
    """Recognise only an unambiguous importable Flask application or no-arg factory."""
    import ast

    candidates = []
    for path in (
        list(root.glob("*.py"))
        + list(root.glob("*/__init__.py"))
        + list(root.glob("src/*/__init__.py"))
    ):
        parts = path.relative_to(root).with_suffix("").parts
        module = ".".join(x for x in parts if x not in ("src", "__init__"))
        if not module.isidentifier() or module in {"test", "tests", "examples", "demo"}:
            continue
        try:
            body = ast.parse(path.read_bytes()).body
        except (SyntaxError, ValueError):
            continue
        names = {
            alias.asname or alias.name
            for node in body
            if isinstance(node, ast.ImportFrom) and node.module == "flask"
            for alias in node.names
            if alias.name == "Flask"
        }
        modules = {
            alias.asname or alias.name
            for node in body
            if isinstance(node, ast.Import)
            for alias in node.names
            if alias.name == "flask"
        }

        def constructs(expr):
            return isinstance(expr, ast.Call) and (
                isinstance(expr.func, ast.Name)
                and expr.func.id in names
                or isinstance(expr.func, ast.Attribute)
                and isinstance(expr.func.value, ast.Name)
                and expr.func.value.id in modules
                and expr.func.attr == "Flask"
            )

        for node in body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and constructs(node.value)
            ):
                candidates.append(module + ":" + node.targets[0].id)
            if (
                isinstance(node, ast.FunctionDef)
                and node.name in {"create_app", "make_app"}
                and len(node.args.args) + len(node.args.posonlyargs)
                == len(node.args.defaults)
                and None not in node.args.kw_defaults
                and any(constructs(e) for e in ast.walk(node))
            ):
                candidates.append(module + ":" + node.name + "()")
    if len(candidates) == 1:
        return candidates[0]


def inferred_apps(root):
    """Find co-located manifests without inferring trust from directory names."""
    import json

    ignore = {
        "tests",
        "test",
        "fixtures",
        "examples",
        "docs",
        "vendor",
        "node_modules",
        "dist",
        "build",
    }
    apps = {}
    manifests = {
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
        "package.json",
        "setup.py",
    }
    for folder in sorted(
        {p.parent for p in root.rglob("*") if p.name in manifests and p.is_file()}
    ):
        parts = folder.relative_to(root).parts
        if any(part.startswith(".") or part.lower() in ignore for part in parts):
            continue
        if (folder / "package.json").exists():
            try:
                scripts = json.loads((folder / "package.json").read_bytes()).get(
                    "scripts", {}
                )
                if re.match(
                    r"^vite(?:\s|$)", scripts.get("dev") or scripts.get("start", "")
                ):
                    apps.setdefault("ui", []).append(folder)
                elif re.match(r"^(?:node |nodemon(?: |$))", scripts.get("start", "")):
                    apps.setdefault("node", []).append(folder)
            except (ValueError, TypeError, AttributeError):
                pass
        if (folder / "go.mod").is_file():
            apps.setdefault("go", []).append(folder)
        if any(
            (folder / n).is_file()
            for n in ("pyproject.toml", "requirements.txt", "setup.py")
        ):
            if folder not in apps.get("node", []) and not any(
                folder.is_relative_to(d) for d in apps.get("py", [])
            ):
                apps.setdefault("py", []).append(folder)
    backend = [p for key in ("go", "py", "node") for p in apps.get(key, [])]
    front = apps.get("ui", [])
    if len(backend) > 1 or len(front) > 1 or (not backend and not front):
        return [("application", root, {})]
    if not front and backend == [root] or not backend and front == [root]:
        return [("application", root, {})]
    return [("backend", p, {}) for p in backend] + [
        ("frontend", p, {"_ui_only": True}) for p in front
    ]


def node_wrapper(args):
    # Only project-declared Node test wrappers that explicitly select the
    # official Node reporter. No inherited shell, argument substitution,
    # arbitrary environment variables or project-defined plugin paths.
    if not args:
        return
    args = list(args)
    env = []
    if args[0] == "cross-env":
        args.pop(0)
        while args and re.fullmatch(
            r"(?:TEST_[A-Z0-9_]+=(?:0|1|true|false)|NODE_ENV=test)", args[0]
        ):
            env.append(args.pop(0))
        if not env or len(set(v.split("=")[0] for v in env)) != len(env):
            return
    if (
        len(args) < 3
        or args[0] != "node"
        or not re.fullmatch(r"(?:\./)?[\w][\w./-]*\.(?:js|mjs|cjs)", args[1])
        or ".." in Path(args[1]).parts
        or not re.search("(?i)test", args[1])
    ):
        return
    reporters = [
        v
        for v in args[2:]
        if re.fullmatch(r"--test-reporter=(?:spec|tap|dot|junit)", v)
    ]
    extra = [v for v in args[2:] if v not in reporters]
    if len(reporters) != 1 or any(
        not re.fullmatch(
            r"--experimental-test-coverage|--test-coverage-(?:include|exclude)=[\w.*?/-]+",
            v,
        )
        for v in extra
    ):
        return
    return dict(
        executable=args[1], env=env, flags=extra, original_reporter=reporters[0]
    )


def node_suites(scripts):
    # Project scripts may contain multiple independent Node suites. Preserve
    # every unsupported step as a gap, never interpret arbitrary shell text.
    suites = {}
    partial = False
    for i, part in enumerate(scripts["test"].split("&&")):
        raw = part.strip()
        named = re.fullmatch(
            r"(?:npm run|pnpm(?: run)?|node --run) (test[:_-][\w:-]+)", raw
        )
        if named:
            raw = scripts.get(named[1], "")
            if not isinstance(raw, str) or (
                not part.strip().startswith("node --run ")
                and any(scripts.get(k + named[1]) for k in ("pre", "post"))
            ):
                partial = True
                continue
        try:
            args = shlex.split(raw)
        except (ValueError, TypeError):
            args = []
        if wrapper := node_wrapper(args):
            suites["node-suite-" + str(i + 1)] = wrapper
            continue
        if args[:2] != ["node", "--test"]:
            partial = True
            continue
        paths = [
            a
            for a in args[2:]
            if not re.fullmatch(r"--test-reporter=(?:spec|tap|dot|junit)", a)
        ]
        if not all(
            re.fullmatch(r"[\w][\w.*/-]*\.(?:js|mjs|cjs)", v)
            and ".." not in Path(v).parts
            for v in paths
        ):
            partial = True
            continue
        suites["node-suite-" + str(i + 1)] = paths
    return suites, partial


def compile_catalogs(root, record, *, django_app=None):
    """Build declared gettext resources in a disposable snapshot, offline."""
    import base64
    import json
    import shutil
    import tempfile

    from .sandbox import call, local

    project = root / "pyproject.toml"
    django = django_app and django_app.resolve().is_relative_to(root.resolve()) and (django_app / "manage.py").is_file()
    if not django:
        if not project.is_file():
            return
        text = project.read_text(errors="replace")
        if not re.search(r"""["'](?:\*|[\w./*-]+)\.mo["']""", text):
            return
    inputs = [
        p
        for p in sorted(root.rglob("LC_MESSAGES/*.po"))
        if not p.with_suffix(".mo").exists() and not p.is_symlink()
        and p.is_file() and p.resolve().is_relative_to(root.resolve())
    ]
    if not inputs or django and not any(p.name in {"django.po", "djangojs.po"}
                                      and p.is_relative_to(django_app) for p in inputs):
        return
    from ..settings import ROOT

    # Django's compilemessages uses GNU msgfmt. Babel alone rejects some
    # legitimate plural forms. Do not rewrite the source translations.
    recipe = ROOT / ("scripts/fusion-runner/Dockerfile.msgfmt" if django
                     else "scripts/fusion-runner/Dockerfile.catalogs")
    tag = "yz-deps:catalog-" + hashlib.sha256(recipe.read_bytes()).hexdigest()[:12]
    image = local(tag)
    if not image:
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copyfile(recipe, Path(tmp) / "Dockerfile")
            call("build", "--pull=false", "-t", tag, tmp, timeout=240)
        image = local(tag)
    require(image, "翻译资源编译器不可用")
    code = """
from babel.messages.pofile import read_po
from babel.messages.mofile import write_mo
from pathlib import Path
import base64,io,json
root=Path('/data')
for path in sorted(root.rglob('LC_MESSAGES/*.po')):
    if path.with_suffix('.mo').exists(): continue
    with path.open('rb') as f:
        data=read_po(f, locale=path.parent.parent.name,abort_invalid=True)
    buf=io.BytesIO()
    write_mo(buf,data)
    print(json.dumps([str(path.relative_to(root)),base64.b64encode(buf.getvalue()).decode()]))
"""
    if django:
        code = """
from pathlib import Path
import base64,json,subprocess
root=Path('/data')
for path in sorted(root.rglob('LC_MESSAGES/*.po')):
    if path.with_suffix('.mo').exists() or path.is_symlink() or not path.is_file(): continue
    if not path.resolve().is_relative_to(root): raise ValueError('invalid path')
    data=subprocess.run(['msgfmt','--check-format','-o','-',str(path)],check=True,
                        stdout=subprocess.PIPE,timeout=30).stdout
    print(json.dumps([str(path.relative_to(root)),base64.b64encode(data).decode()]))
"""
    raw = call(
        "run",
        "--rm",
        "--read-only",
        "--network=none",
        "--user=65534:65534",
        "--cap-drop=ALL",
        "--pids-limit=20",
        "--memory=512m",
        "--mount",
        "type=bind,source=" + str(root.resolve()) + ",target=/data,readonly",
        image,
        "python3" if django else "python",
        "-I",
        "-c",
        code,
        timeout=240,
    )
    outputs = dict(json.loads(v) for v in raw.splitlines())
    require(
        set(outputs) == {p.relative_to(root).as_posix() for p in inputs},
        "翻译清单不完整",
    )
    data = {name: base64.b64decode(v, validate=True) for name, v in outputs.items()}
    for name, b in data.items():
        with (root / name).with_suffix(".mo").open("xb") as dest:
            dest.write(b)
    record.append(
        dict(
            stack="gettext",
            compiler="msgfmt" if django else "babel",
            image=image,
            source="offline",
            manifest=hashlib.sha256(recipe.read_bytes()).hexdigest(),
            files=[
                dict(
                    path=k,
                    po=hashlib.sha256((root / k).read_bytes()).hexdigest(),
                    mo=hashlib.sha256(v).hexdigest(),
                )
                for k, v in data.items()
            ],
        )
    )
