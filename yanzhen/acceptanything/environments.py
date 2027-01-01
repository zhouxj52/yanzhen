"""Framework conventions for isolated web applications. No host evaluation of project code."""

import hashlib
import json
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from ..settings import ROOT
from .formats import require
from .python_layout import Requirements, locked_install, owner, read_requirements
from .runtime import diagnostic, python_tag, settings_module
from .sandbox import call, local, read


def django_root(root):
    options = [p.parent for p in root.rglob("manage.py") if settings_module(p.parent)]
    return min(options, key=lambda p: (len(p.parts), str(p))) if options else None


def imported_extras(root, tables):
    """Only explicitly declared fixture providers and statically imported extras."""
    import ast
    from .python_layout import FIXTURE_PROVIDERS, IMPORT_ALIASES

    candidates = {}
    for table in tables:
        for name in ("dev", "development"):
            for line in table.get(name, []):
                if not isinstance(line, str):
                    continue
                try:
                    req = Requirement(line)
                except ValueError:
                    continue
                if not req.url and not req.extras:
                    candidates.setdefault(canonicalize_name(req.name), set()).add(line)
    if not candidates and not (root / "uv.lock").is_file():
        return []
    test_imports = set()
    used = set(FIXTURE_PROVIDERS)
    for file in root.rglob("*.py"):
        if file.is_symlink() or any(
            p in {"vendor", "node_modules", "examples", "docs", "build", "dist"}
            or p.startswith(".")
            for p in file.relative_to(root).parts
        ):
            continue
        try:
            tree = ast.parse(file.read_bytes())
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [v.name for v in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                names = [node.module]
            for module in names:
                top = module.split(".")[0]
                if not (root / top).exists() and not (root / (top + ".py")).exists():
                    key = canonicalize_name(top)
                    used.add(key)
                    if (set(file.relative_to(root).parts[:-1]) & {"test", "tests"}
                            or file.name.startswith("test_") or file.name.endswith("_test.py")
                            or file.name == "conftest.py"):
                        test_imports.add(key)
                    if key in IMPORT_ALIASES and key not in candidates:
                        used.add(IMPORT_ALIASES[key])
    # Ambiguity in optional pins must not expand into an unbounded install.
    from .python_layout import locked_test_imports
    direct = [next(iter(v)) for k, v in candidates.items() if k in used and len(v) == 1]
    return sorted(direct + locked_test_imports(root, set(candidates), test_imports))


def django_deps(root, *, runtime=False, version=None):
    return _django_manifest(root, runtime=runtime, version=version)[0]


def _django_manifest(snapshot, *, runtime=False, version=None):
    root = owner(snapshot, django_root(snapshot))
    lock = Requirements()
    spec = tomllib.loads(read(root / "pyproject.toml"))
    proj = spec.get("project", {})
    lines = list(proj.get("dependencies", []))
    if not lines:
        from .restoration import poetry

        lines = poetry(root)
    if lines:
        lines.extend(spec.get("build-system", {}).get("requires", []))
        for table in [
            proj.get("optional-dependencies", {}),
            spec.get("dependency-groups", {}),
        ]:
            for key in (
                ["test", "tests", "testing"]
                if runtime
                else ["test", "tests", "testing", "e2e"]
            ):
                for v in table.get(key, []):
                    if not isinstance(v, str):
                        continue
                    # A runtime may need project extras, but no static analysis or packaging tools.
                    if runtime and re.match(
                        r"(?i)^(?:vdt\.|tox\b|black\b|pylint\b|isort\b|coverage\b|ruff\b|mypy\b|types-|django-stubs\b)",
                        v,
                    ):
                        continue
                    lines.append(v)
    else:
        lock = read_requirements(snapshot, root, runtime)
        lines = lock.lines.copy()
    require(lines, "未找到静态依赖声明")
    if proj.get("dependencies"):
        extra = imported_extras(
            root,
            [proj.get("optional-dependencies", {}), spec.get("dependency-groups", {})],
        )

        existing = {canonicalize_name(Requirement(v).name) for v in lines}
        lines.extend(
            x for x in extra if canonicalize_name(Requirement(x).name) not in existing
        )
    if runtime and not lock.hashes:
        # The isolated server uses Django runserver. Production WSGI process
        # managers are not a substitute for runtime application dependencies.
        managers = {"uwsgi", "gunicorn", "waitress"}
        if not any(
            re.search(
                r"(?m)^\s*(?:import|from)\s+(?:gunicorn|uwsgi|waitress)\b", read(f)
            )
            for f in root.rglob("*.py")
        ):
            lines = [x for x in lines if Requirement(x).name.lower() not in managers]
        lines = [
            x
            for x in lines
            if Requirement(x).name.lower()
            not in {
                "coverage",
                "pytest-cov",
                "flake8",
                "black",
                "mypy",
                "ruff",
                "isort",
            }
        ]
        # Some legacy build and test plugins import pkg_resources at runtime.
        requirements = [Requirement(x) for x in lines]
        if any(
            x.name == "setuptools" and x.specifier.contains("80.9.0")
            for x in requirements
        ):
            lines.append("setuptools<81")
        versions = re.findall(
            r"(?im)^\s*django\d+:\s*(django[><=][^\s]+)", read(root / "tox.ini")
        )
        if versions:
            lines.append(version or versions[-1])
    if lock.hashes:
        existing = {canonicalize_name(Requirement(v).name) for v in lines}
        lines.extend(
            name for name in ("pytest", "pytest-django") if name not in existing
        )
    else:
        lines.extend(["pytest", "pytest-django"])
    for line in lines:
        require(
            "\n" not in line
            and "\r" not in line
            and not Requirement(line).url
            and not line.rstrip().endswith("\\"),
            "不支持动态依赖或自定义源",
        )
    return ("\n".join(dict.fromkeys(lines)) + "\n").encode(), root, lock


def framework_image(
    root, stack, record, *, runtime=False, version=None, tools=True, pin=None, build_tools=()
):
    recipe = (ROOT / "scripts" / "fusion-runner" / ("Dockerfile." + stack)).read_bytes()
    files = {"Dockerfile": recipe}
    manifest = b""
    if stack == "django":
        manifest, folder, declaration = _django_manifest(
            root, runtime=runtime, version=version
        )
        requirements_digest = hashlib.sha256(manifest).hexdigest()
        files["requirements.txt"] = manifest
        version_tag = (
            python_tag(folder)
            if (
                tomllib.loads(read(folder / "pyproject.toml"))
                .get("project", {})
                .get("requires-python")
            )
            else python_tag(root)
        )
        if declaration.hashes and pin:
            require(
                (
                    runtime
                    or any(
                        canonicalize_name(Requirement(k).name)
                        in ("pytest", "pytest-django")
                        for k in declaration.hashes
                    )
                )
                and all(k in declaration.hashes for k in pin),
                "只允许还原已核实依赖清单中的锁定源码包",
            )

        if version_tag != "3.12":
            from .sandbox import obtain

            tag = "python:" + version_tag + "-slim"
            image_id, base = obtain(tag, ["mirror.gcr.io/library/" + tag])
            recipe = (
                "FROM " + base + "\n# " + image_id + "\n"
            ).encode() + recipe.split(b"\n", 1)[1]
            files["Dockerfile"] = recipe
        record.append(
            dict(
                stack=stack,
                source="resolution",
                directory=folder.relative_to(root).as_posix(),
                sources=declaration.sources,
                hashed=len(declaration.hashes),
                python=version_tag,
                profile="runtime" if runtime else "full",
                manifest_sha256=requirements_digest,
                selected=[Requirement(v).name for v in manifest.decode().splitlines()],
            )
        )
    if stack == "django" and re.search(rb"(?im)^playwright(?:[ =>~<]|$)", manifest):
        recipe = recipe.replace(
            b"USER 65534:65534",
            b"ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers\nRUN apt-get -o Acquire::Retries=2 update && apt-get install -y --no-install-recommends libatomic1 && python -m playwright install --with-deps --only-shell chromium\nUSER 65534:65534",
        )
        files["Dockerfile"] = recipe
    if stack == "django" and declaration.hashes:
        locked_install(files, declaration.hashes)
        recipe = files["Dockerfile"]
        manifest = files["requirements.txt"]
        record[-1]["install_sha256"] = hashlib.sha256(manifest).hexdigest()
    elif stack == "django" and (folder / "uv.lock").is_file():
        from .locked_python import extend

        arch = call(
            "image",
            "inspect",
            "--format",
            "{{.Architecture}}",
            recipe.splitlines()[0].decode().split()[1],
            check=False,
        )
        if not arch:
            arch = call("version", "--format", "{{.Server.Arch}}")
        required = {
            "python-magic": "libmagic1",
            "scikit-learn": "libgomp1",
            "python-gnupg": "gnupg",
            "pillow": "libjpeg62-turbo",
        }
        libs = sorted(
            {
                required[Requirement(v).name]
                for v in manifest.decode().splitlines()
                if Requirement(v).name in required
            }
        )
        if libs:
            files["Dockerfile"] = recipe.replace(
                b"libpq5 libcurl4 ca-certificates",
                b"libpq5 libcurl4 ca-certificates " + " ".join(libs).encode(),
            )
            record.append(dict(stack=stack, source="shared-libraries", packages=libs))
        extend(files, folder, version_tag, arch, record, build_tools=build_tools)
        recipe = files["Dockerfile"]
    if stack == "django":
        from .configuration import system_packages

        packages = system_packages(root) if tools else []
        if packages:
            # Keep Python wheels cached independently from the system utilities.
            recipe = recipe.replace(
                b"USER 65534:65534",
                (
                    'RUN for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do if test -f "$f"; then sed -i \'s|http://deb.debian.org|https://deb.debian.org|g\' "$f"; fi; done && apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y --no-install-recommends '
                    + " ".join(packages)
                    + " && rm -rf /var/lib/apt/lists/*\nUSER 65534:65534"
                ).encode(),
            )
            files["Dockerfile"] = recipe
            record.append(dict(stack=stack, source="declared-tools", packages=packages))
    if pin:
        from .source_wheels import prepare

        recipe = files["Dockerfile"] = prepare(files, recipe, pin, record)
    key = hashlib.sha256(
        recipe
        + (
            b"".join(
                hashlib.sha256(files[key]).digest()
                for key in sorted(files)
                if key.startswith("release")
            )
            if pin
            else b""
        )
        + manifest
        + files.get("constraints.txt", b"")
    ).hexdigest()
    tag = "yz-deps:" + stack + "-" + key[:12]
    image = local(tag)
    origin = "cached"
    if not image:
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                (Path(tmp) / name).write_bytes(data)
            try:
                build = subprocess.run(
                    [
                        "docker",
                        "build",
                        "--progress=plain",
                        "--pull=false",
                        "-t",
                        tag,
                        tmp,
                    ],
                    capture_output=True,
                    timeout=1500
                    if "constraints.txt" in files or b"--require-hashes" in recipe
                    else 480,
                )
            except subprocess.TimeoutExpired as exc:
                raise ValueError("框架依赖构建超时") from exc
            if build.returncode:
                reason = diagnostic(build.stderr)
                wheel_error = None
                if stack == "django" and b"AS wheels" in recipe:
                    from .build_profiles import missing
                    uv = next((r for r in reversed(record) if r.get("source") == "uv-direct"), {})
                    wheel_error = missing(build.stderr, uv.get("archives", []))
                    if wheel_error:
                        reason = "隔离源码构建缺少工具 " + wheel_error["tool"]
                record.append(
                    dict(
                        stack=stack,
                        source="blocked",
                        manifest=key,
                        exit=build.returncode,
                        reason=reason,
                        diagnostic_sha256=hashlib.sha256(build.stderr).hexdigest(),
                        **(dict(requirement_sha256=requirements_digest,
                                profile="runtime" if runtime else "full")
                           if stack == "django" else {}),
                        **(dict(wheel_error=wheel_error, lock_sha256=uv["lock_sha256"])
                           if wheel_error else {}),
                    )
                )
                if (
                    stack == "django"
                    and packages
                    and not wheel_error
                    and not reason.startswith(
                        ("缺少可安装发行包", "依赖摘要与锁文件不符")
                    )
                ):
                    record.append(
                        dict(
                            stack=stack,
                            source="omitted-tools",
                            packages=packages,
                            reason=reason,
                        )
                    )
                    return framework_image(
                        root,
                        stack,
                        record,
                        runtime=runtime,
                        version=version,
                        tools=False,
                        pin=pin,
                        build_tools=build_tools,
                    )
                raise ValueError("框架构建未完成 " + reason)
            image = local(tag)
            require(image, "框架环境构建失败")
        origin = "built"
    record.append(
        dict(stack=stack, manifest=key, image=image, source=origin, files=list(files))
    )
    return image


def declared_asset_build(root):
    """Select a documented one-shot local build only for a matching CI runtime."""
    from .configuration import django_ci_flags
    import json

    try:
        data = json.loads(read(root / "package.json"))
        if not isinstance(data, dict) or not isinstance(data.get("scripts"), dict):
            return "build"
        options = set(data["scripts"]) & {
            "build:local",
            "build:dev",
            "build:development",
            "build:test",
        }
        if len(options) != 1:
            return "build"
        key = options.pop()
        docs = [
            file
            for file in root.glob("README*")
            if file.is_file() and not file.is_symlink()
        ]
        module = settings_module(root)
        if (
            module
            and django_ci_flags(root, module).get("value", "").lower() in {"true", "1"}
            and any(
                re.search(
                    r"(?m)\b(?:npm|pnpm) run " + re.escape(key) + r"(?![\w:-])", read(p)
                )
                for p in docs
            )
        ):
            return key
    except (ValueError, OSError):
        pass
    return "build"


def stage_static(sb, *, app=None, settings=None):
    """Transfer only new browser assets from an offline build to the ephemeral service.
    No checkout, manifest, application source or original static file is overwritten.
    """
    from ..verifyagent.source_runner import workspace, docker

    record = sb.info["static_builds"] = []
    for runner, rel in sb.project.get("workdirs", {}).items():
        if not runner.startswith("npm-build"):
            continue
        root = sb.root / rel
        image = sb.project["runners"].get(runner)
        if image and (root/"package.json").is_file():
            from .assets import vite_destination, frontend_assets
            try:
                if app and settings:
                    from .web_delivery import declared
                    if delivery := declared(sb.root, rel, app, settings):
                        frontend_assets(sb,rel,image,delivery=delivery)
                        continue
                if endpoint := vite_destination(sb.root,rel):
                    frontend_assets(sb,rel,image,vite=endpoint)
                    continue
            except (TypeError, ValueError, KeyError, AttributeError, OSError, RecursionError):
                sb.issues.append("前端构建交付目标未核验 " + rel)
                continue
        if image and (root / "angular.json").is_file():
            from .assets import angular_bundle, frontend_assets

            try:
                bundle = angular_bundle(sb.root, rel)
                if bundle:
                    frontend_assets(sb, rel, image, bundle)
                    continue
            except (TypeError, ValueError, AttributeError, KeyError, OSError):
                sb.issues.append("未能解析前端交付声明 " + rel)
                continue
        lock = next(
            (
                v
                for v in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
                if (root / v).is_file()
            ),
            None,
        )
        if (
            not image
            or not lock
            or not (rel == "." or any(p.is_dir() for p in root.rglob("static")))
        ):
            continue
        row = dict(workdir=rel, image=image, files=[], state="blocked")
        record.append(row)
        try:
            with workspace(
                sb.root, image, compile_tools=True, node_compile=True
            ) as handle:
                args = ("exec", "-w", "/tmp/project/" + rel, handle)
                cmd = (
                    ["pnpm", "--config.verify-deps-before-run=false", "run", "build"]
                    if lock == "pnpm-lock.yaml"
                    else ["yarn", "--offline", "--non-interactive", "run", "build"]
                    if lock == "yarn.lock" else ["npm", "--offline", "run", "build"]
                )
                cmd[-1] = declared_asset_build(root)
                row["command"] = cmd
                result = docker(
                    *args,
                    "sh",
                    "-ec",
                    'cmp "/deps/$1" "$1"; shift; cp -R /deps/node_modules .; exec "$@"',
                    "run",
                    lock,
                    *cmd,
                    capture=True,
                    timeout=180,
                    check=False,
                )
                row.update(
                    exit_code=result.returncode,
                    output_sha256=hashlib.sha256(result.stdout).hexdigest(),
                )
                require(not result.returncode, "离线资源构建失败")
                paths = docker(
                    *args,
                    "find",
                    ".",
                    "-name",
                    "node_modules",
                    "-prune",
                    "-o",
                    "-type",
                    "f",
                    "-print0",
                    capture=True,
                ).stdout
                for raw in sorted(paths.split(b"\0")):
                    path = Path(raw.decode())
                    if "static" not in path.parts or path.suffix.lower() not in {
                        ".js",
                        ".css",
                        ".mjs",
                        ".woff",
                        ".woff2",
                        ".png",
                        ".webp",
                        ".jpg",
                        ".svg",
                    }:
                        continue
                    dest = root / path
                    if (
                        dest.exists()
                        or dest.is_symlink()
                        or not dest.resolve().is_relative_to(root.resolve())
                    ):
                        continue
                    data = docker(*args, "cat", "--", str(path), capture=True).stdout
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with dest.open("xb") as f:
                        f.write(data)
                    row["files"].append(
                        dict(
                            path=dest.relative_to(sb.root).as_posix(),
                            sha256=hashlib.sha256(data).hexdigest(),
                        )
                    )
                row["state"] = "ready"
        except (ValueError, OSError) as exc:
            row["error"] = type(exc).__name__
            sb.issues.append("静态资源未完整交付 " + rel)


def serve_django(sb, app):
    # A generic pytest interpreter cannot represent a framework test environment.
    # Explicitly pre-provisioned images are left intact as independent checks.
    import os

    runners = sb.project["runners"]
    if (
        runners.get("pytest")
        and not os.getenv("YZ_PYTEST_IMAGE")
        and runners["pytest"] == local("yanzhen-python-runner:1")
    ):
        runners["pytest"] = None
    module = (None, settings_module(app))
    settings = app.joinpath(*module[1].split(".")).with_suffix(".py") if module[1] else None
    stage_static(sb, app=app, settings=settings)
    require(module[1], "无法绑定静态 Django 设置模块")
    rel = app.relative_to(sb.root).as_posix()
    require(re.fullmatch(r"[\w./-]+", rel), "管理命令路径不合法")
    deps = sb.info["dependencies"]
    versions = re.findall(
        r"(?im)^\s*django\d+:\s*(django[><=][^\s]+)", read(sb.root / "tox.ini")
    )
    attempts = sb.info["attempts"] = []
    options = [
        (True, None),
        (False, None),
        *((True, v) for v in reversed(versions[:-1])),
    ]

    # Prefer an already provisioned image when an offline dependency set is present.
    def cached(pair):
        runtime, version = pair
        try:
            deps = django_deps(sb.root, runtime=runtime, version=version)
            recipe = (ROOT / "scripts/fusion-runner/Dockerfile.django").read_bytes()
            if re.search(rb"(?im)^playwright(?:[ =>~<]|$)", deps):
                return True  # Attempt the declared browser group before falling back.
            return bool(
                local(
                    "yz-deps:django-" + hashlib.sha256(recipe + deps).hexdigest()[:12]
                )
            )
        except ValueError:
            return False

    # A verified development lock provides the native runner used below;
    # prefer it when available, so runtime-only images do not mask test dependencies.
    try:
        _, _, full_lock = _django_manifest(sb.root)
    except ValueError:
        full_lock = Requirements()
    if full_lock.hashes and any(
        canonicalize_name(Requirement(v).name) == "pytest-django"
        for v in full_lock.lines
    ):
        options = [(False, None), (True, None)]
    else:
        options.sort(key=lambda p: not cached(p))
    for runtime, version in options:
        attempt = dict(
            dependencies="runtime" if runtime else "full",
            version=version or (versions[-1] if versions and runtime else "declared"),
        )
        attempts.append(attempt)
        try:
            image = framework_image(
                sb.root, "django", deps, runtime=runtime, version=version
            )
            if any(x.get("source") == "omitted-tools" for x in deps):
                sb.issues.append("系统工具安装失败，保留可执行的框架检查")
            attempt["image"] = image
            if any(a.get("image") == image for a in attempts[:-1]):
                attempt["result"] = "already attempted"
                continue
            attempt["settings"] = module[1]
            if runtime:
                try:
                    full = django_deps(sb.root)
                    selected = django_deps(sb.root, runtime=True, version=version)
                    attempt["omitted"] = sorted(
                        set(Requirement(v).name for v in full.decode().splitlines())
                        - set(
                            Requirement(v).name for v in selected.decode().splitlines()
                        )
                    )
                except ValueError:
                    attempt["full_unresolved"] = True
            launch(sb, image, rel, module)
            attempt["result"] = "ready"
            return
        except ValueError as exc:
            attempt.update(
                result="blocked", reason=str(exc)[:180], diagnostics=sb.diagnostics()
            )
            from ..verifyagent.projects import MANAGED_ORIGINS

            MANAGED_ORIGINS.discard(sb.origin)
            for k, ident in reversed(list(sb.services.items())):
                require(call("rm", "-fv", ident, check=False), "无法释放失败的服务")
                del sb.services[k]
            while len(sb.networks) > 1:
                require(
                    call("network", "rm", sb.networks[-1], check=False),
                    "无法清理备用网络",
                )
                sb.networks.pop()
            sb.info["services"].clear()
            sb.sessions.clear()
    raise ValueError("框架运行环境不可用，见环境尝试记录")


def django_command(root, app):
    """Bind a complete declared suite. Never expand arbitrary wrappers or test labels."""
    import shlex

    local = app / "pyproject.toml"
    if local.is_file() and not local.is_symlink():
        try:
            spec = tomllib.loads(read(local))
        except (ValueError, RecursionError):
            spec = {}
        tool = spec.get("tool")
        # A nested module may be invoked via a task runner from its own cwd.
        for name in ("taskipy", "poe"):
            config = tool.get(name) if isinstance(tool, dict) else None
            tasks = config.get("tasks") if isinstance(config, dict) else None
            value = tasks.get("test") if isinstance(tasks,dict) else None
            if isinstance(value,dict):
                value = value.get("cmd")
            if not isinstance(value,str):
                continue
            try:
                args = shlex.split(value)
            except ValueError:
                continue
            if (args[:3] in (["python","manage.py","test"], ["python3","manage.py","test"])
                    and all(x in {"--pattern=test*.py", "--noinput", "--no-input"} for x in args[3:])):
                return local.relative_to(root).as_posix() + "#tool." + name + ".tasks.test"
    paths = [*sorted((app / ".github/workflows").glob("*.y*ml")), *sorted(app.glob("README*")), app / "tox.ini"]
    suite = re.compile(
        r"(?m)^[ \t]*(?:(?:- )?run:[ \t]*|\$[ \t]+|commands[ \t]*=[ \t]*)?"
        r"(?:python(?:3(?:\.\d+)?)?[ \t]+)?(?:\./)?manage\.py[ \t]+test"
        r"(?:[ \t]+(?:--no-?input|--pattern=test\*\.py))*[ \t]*$"
    )
    for path in paths:
        if (not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(root.resolve())
                and suite.search(read(path))):
            return path.relative_to(root).as_posix()
    return None


def launch(sb, image, rel, module, *, release=None):
    runners = sb.project["runners"]
    for k in ["undetected", "pytest"]:
        runners.pop(k, None)
    if not release:
        if "wheel" in runners:
            runners["wheel"] = image
        runners["django-test"] = image
    sb.project["workdirs"]["django-test"] = rel
    sb.project["django_settings"] = module[1]
    project = sb.project
    if command := django_command(sb.root, sb.root / rel):
        project["django_command"] = command
    from .configuration import (
        django_storage,
        django_variables,
        django_test_profile,
        django_postgres,
    )

    if project.get("django_command"):
        profile = django_test_profile(sb.root / rel)
        if profile:
            project["django_test_profile"] = profile
            sb.info["native_profile"] = profile

    bindings = django_variables(sb.root / rel, module[1])
    data = {"secret": sb.secret, "hosts": "127.0.0.1,localhost"}
    if "redis" in bindings.values():
        try:
            sb.infrastructure("redis", ("redis", "7.4-alpine"))
            data["redis"] = "redis://redis:6379/0"
        except ValueError:
            sb.issues.append("缓存服务未准备好")
    sb.info["bindings"] = [
        dict(variable=k, kind=v) for k, v in bindings.items() if v in data
    ]
    project["django_bindings"] = bindings
    env = dict(
        PYTHONPATH="/tmp/project:/tmp/project/src",
        ALLOWED_HOSTS="127.0.0.1,localhost",
        SECRET_KEY=sb.secret,
        DJANGO_SETTINGS_MODULE=module[1],
    )
    env.update({k: data[v] for k, v in bindings.items() if v in data})
    from .configuration import django_ci_flags

    from .django_recovery import temporary_paths

    directories = temporary_paths(sb.root / rel, module[1])
    if directories:
        env.update(directories)
        sb.info["temporary_directories"] = directories
    profile = django_ci_flags(sb.root / rel, module[1])
    if profile:
        sb.info["ci_profile"] = profile
        env[profile["variable"]] = profile["value"]
    storage = django_storage(sb.root / rel, module[1])
    postgres = not storage and django_postgres(sb.root / rel, module[1])
    if storage:
        env.update(storage)
        sb.info["storage_profile"] = {
            "backend": "sqlite3",
            "variables": sorted(storage),
            "scope": "isolated",
            "parity": "unverified",
        }
    elif postgres:
        sb.infrastructure("database", ("postgres", "16-alpine"))
        env["DATABASE_URL"] = f"postgresql://runner:{sb.secret}@database:5432/test"
        sb.info["storage_profile"] = {
            "backend": "postgresql",
            "variables": ["DATABASE_URL"],
            "scope": "isolated",
            "parity": "unverified",
        }
    from .django_recovery import site_environment

    mounts = []
    binding = site_environment(sb, sb.root / rel, module[1], mounts)
    runner = ROOT / "scripts/fusion-runner/prepare_django.py"
    # Some applications require migrations before the first django.setup().
    # Use the declared management entry for persistent isolated databases only.
    pre_migrate = bool(
        storage
        and ":memory:" not in storage.values()
        or postgres
    )
    from . import static_delivery
    settings=(sb.root/rel).joinpath(*module[1].split(".")).with_suffix(".py")
    static_delivery.stage(sb,settings,sb.root/rel)
    build = ""
    if release:
        from .django_release import BUILD_NAME
        require(image==project["runners"]["wheel"]==release["worker"] and
                release["application"]==project["runners"]["django-test"] and
                release["snapshot"]==project["source_sha256"] and release["settings"]==module[1] and
                release["folder"]==rel and BUILD_NAME.fullmatch(release["command"]) and
                len(release["mode"])==1 and all(re.fullmatch("(?:[A-Z][A-Z0-9_]*_)?DEBUG",k) and v=="false"
                                                  for k,v in release["mode"].items()),"构建工具或目录有误")
        env.update(release["mode"],BROWSER="none")
        build = ('echo assets > /tmp/.yz-stage; cp -R /opt/npm-seed /tmp/yz-npm; '
                 'python -u manage.py "$2" > /tmp/.yz-assets 2>&1; ')
    init = ("echo migrate > /tmp/.yz-stage; python -u manage.py migrate --noinput --verbosity=1 > /tmp/.yz-migrations; "
            if pre_migrate else "")
    ident = sb.start(
        "application",
        image,
        [
            "-ec",
            binding
            + 'cp -R /source /tmp/project; cd "/tmp/project/$1"; '
            + init
            + "echo fixtures > /tmp/.yz-stage; python /runner.py; "
            + build
            + "echo serve > /tmp/.yz-stage; "
            + "exec python manage.py runserver --noreload "
            + "0.0.0.0:8000",
            "runner",
            rel,
            *([release["command"]] if release else []),
        ],
        env,
        source=True,
        entry="/bin/sh",
        extras=[
            *mounts,
            "--mount",
            f"type=bind,source={runner},target=/runner.py,readonly",
            "--mount",
            f"type=bind,source={runner.with_name('declared_data.py')},target=/declared_data.py,readonly",
            "--mount",
            f"type=bind,source={runner.with_name('runtime_catalog.py')},target=/runtime_catalog.py,readonly",
        ],
    )
    sb.primary = ("application", 8000)
    sb.info["services"][-1].update(entry=rel + "/manage.py runserver", port=8000,
                                  staticfiles=bool(getattr(sb,"delivery_root",None)),
                                  stages=(["migrate"] if pre_migrate else []) + ["fixtures"] + (["assets"] if release else []) + ["serve"])
    sb.gateway()
    if release:
        line=call("exec",ident,"sh","-ec","test -f /tmp/.yz-assets && test ! -L /tmp/.yz-assets && sha256sum /tmp/.yz-assets")
        require(re.fullmatch(r"[0-9a-f]{64}  /tmp/\.yz-assets",line.strip()),"缺少资源构建回执")
        sb.info["release_build"]=dict(log_sha256=line[:64],worker=image,command=release["command"],exit_code=0)
    static_delivery.verify(sb)
    data = call("exec", ident, "cat", "/tmp/.fixtures")
    import json

    state = json.loads(data)
    sb.catalog = state.pop("catalog", {})
    sb.principals = state.pop("principals", {})
    sb.project["runtime_directories"] = state.get("directories", [])
    sessions = state.pop("sessions")
    for name, pair in sessions.items():
        if (
            re.fullmatch(r"admin|owner|staff|user|member\d+|group\d+", name)
            and len(pair) == 2
            and all(isinstance(x, str) and re.fullmatch(r"[\w.:=-]+", x) for x in pair)
        ):
            sb.sessions[name] = pair
    require(
        len({pair[1] for pair in sb.sessions.values()}) == len(sb.sessions),
        "测试身份未隔离",
    )
    sb.headers = {}
    for actor, row in state.pop("csrf", {}).items():
        if actor not in sb.sessions or not isinstance(row, list) or len(row) != 3:
            continue
        cookie, value, token = row
        if not (
            re.fullmatch(r"[\w.-]+", cookie)
            and re.fullmatch("[A-Za-z0-9]{32}", value)
            and re.fullmatch("[A-Za-z0-9]{64}", token)
        ):
            continue
        session_id, session = sb.sessions[actor]
        if session_id != cookie:
            sb.sessions[actor] = {session_id: session, cookie: value}
            sb.headers[actor] = {"X-CSRFToken": token}
    from .prerequisites import identities
    sb.info["state"] = dict(framework="django", roles=list(sb.sessions),
                            principals=identities(sb), **state)
    sb.issues.extend("测试身份准备失败 " + x for x in state["issues"])


def php_entry(root):
    """Do not expose the checkout when the front controller is in a public directory."""
    main_entry = root / "index.php"
    if main_entry.is_symlink():
        return None
    if all((root / name).is_file() for name in ("artisan", "bootstrap/app.php", "composer.json")):
        from .php_runtime import public_landing

        # A framework's checkout is never a fallback document root.
        if (root / "public").is_symlink() or (root / "public/index.php").is_symlink():
            return None
        if main_entry.exists():
            return "public" if public_landing(root) else None
    main = read(root / "index.php")
    redirects = re.findall(
        r"""(?i)\bheader\s*\(\s*['"]location:\s*/?([A-Za-z0-9_-]+)/['"]""", main
    )
    if len(redirects) == 1 and (root / redirects[0] / "index.php").is_file():
        return redirects[0]
    if (root / "index.php").is_file():
        return "."
    dirs = [
        p
        for p in ("public", "web", "www", "htdocs", "webroot")
        if (root / p / "index.php").is_file()
    ]
    return dirs[0] if len(dirs) == 1 and (root / "composer.json").is_file() else None


def php_dependencies(root):
    """A platform-only composer.json needs PHP extensions, not a vendor tree."""
    if (root / "vendor/autoload.php").is_file():
        return "bundled"
    if not (root / "composer.json").is_file():
        return "standalone"
    spec = json.loads(read(root / "composer.json"))
    require(
        isinstance(spec, dict) and isinstance(spec.get("require", {}), dict),
        "Composer 声明异常",
    )
    libs = [
        k
        for k in spec.get("require", {})
        if not re.fullmatch(r"php(?:-\w+)?|(?:ext|lib)-[\w-]+", k)
    ]
    require(
        not libs
        and not spec.get("autoload")
        and not any(
            re.search(
                r"""(?:require|include)(?:_once)?\b[^\n;]*vendor/autoload\.php""",
                read(f),
            )
            for f in root.rglob("*.php")
            if not {"test", "tests", "docs", "vendor"} & set(f.relative_to(root).parts)
        ),
        "未准备 Composer 应用依赖",
    )
    return "platform"


def php_suites(root):
    explicit = sorted((root / "tests").glob("*.sqlite.xml"))
    candidates = explicit or [
        next(
            (
                root / n
                for n in ("phpunit.xml", "phpunit.xml.dist", "phpunit.dist.xml")
                if (root / n).is_file()
            ),
            None,
        )
    ]
    result = {}
    for path in candidates:
        if (
            not path
            or not re.fullmatch(r"[\w.-]+", path.name)
            or "<phpunit" not in read(path)
        ):
            continue
        key = "phpunit-" + hashlib.sha256(path.name.encode()).hexdigest()[:12]
        result[key] = path.relative_to(root).as_posix()
    return result


def serve_php(sb, *, runtime=None, profile=None):
    from . import composer, php_runtime

    proposals = php_runtime.options(sb.root)
    if profile is not None:
        require(profile in proposals, "PHP 启动依据已改变")
        require(runtime is None or runtime == profile.get("runtime"), "解释器与迁移审批不符")
        runtime = profile.get("runtime")
    elif proposals:
        raise ValueError("PHP 应用声明了数据库和迁移，需要选择隔离初始化方式")

    vendor = ""
    install = ""
    template = ""
    destination = ""
    project = sb.root
    if (
        (project / "composer.lock").is_file()
        and (project / "composer.json").is_file()
        and not (project / "vendor/autoload.php").is_file()
    ):
        image, vendor = composer.replay(
            project,
            sb.info["dependencies"],
            **({"runtime": runtime} if runtime else {}),
        )
        install = composer.MOUNT
    else:
        image = framework_image(sb.root, "php", sb.info["dependencies"])
    entry = php_entry(sb.root)
    require(entry is not None, "缺少唯一 PHP 公开入口")
    suites = php_suites(sb.root)
    if suites and vendor:
        from . import laravel_tests
        if not profile or not laravel_tests.register(sb,suites):
            sb.issues.append("PHPUnit 缺少可独立核实的测试数据库或开发套件")
        suites = {}
    if suites:
        sb.project["runners"].pop("undetected", None)
        sb.project["php_suites"] = suites
        sb.project["runners"].update(dict.fromkeys(suites, image))
    configs = []
    for path in sb.root.glob("*-sample.php"):
        if re.fullmatch(r"[\w-]+-sample.php", path.name):
            text = read(path)
            for key in ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"):
                if not re.search(r"define\(\s*['\"]" + key + r"['\"]\s*,", text):
                    break
            else:
                configs.append(path)
    require(len(configs) <= 1, "存在多个数据库配置模板")
    extras = []
    frontend = None
    if profile:
        require(not configs and vendor == "vendor", "PHP 多种初始化方式冲突")
        name = ""
        php_runtime.prepare(sb, profile, extras)
        before = len(sb.info.get("static_builds", []))
        install = "echo install > /tmp/.yz-stage; " + install + php_runtime.bundle(sb, extras) + php_runtime.SETUP
        if len(sb.info.get("static_builds", [])) > before:
            frontend = sb.info["static_builds"][-1]
    elif configs:
        sample = configs[0]
        name = sample.name.replace("-sample.php", ".php")
        require(not (sb.root / name).exists(), "已有数据库配置，未替换")
        sb.infrastructure("database", ("mariadb", "10.6"))
        text = read(sample)
        for key, v in {
            "DB_HOST": "database",
            "DB_NAME": "test",
            "DB_USER": "runner",
            "DB_PASSWORD": sb.secret,
        }.items():
            text, count = re.subn(
                r"""(define\(\s*['"]""" + key + r"""['"]\s*,\s*)['"][^'"]*['"]""",
                r"\1'" + v + "'",
                text,
            )
            require(count == 1, "无法绑定数据库参数")
        temp = sb.root.parent / name
        temp.write_text(text)
        # Ephemeral environment config only, outside the source snapshot.
        extras = ["--mount", f"type=bind,source={temp},target=/config,readonly"]
    else:
        name = ""
        if not vendor:
            sb.info["dependencies"].append(
                dict(stack="php", source=php_dependencies(sb.root))
            )
        binding = composer.sample_copy(sb.root)
        if binding:
            template, destination = binding["source"], binding["destination"]
            sb.info["configuration_template"] = binding
    sb.start(
        "application",
        image,
        [
            "-ec",
            "cp -R /source /tmp/project; cd /tmp/project; "
            'if [ -n "$1" ]; then cp /config "$1"; fi; '
            'if [ -n "$4" ]; then test ! -e "$5"; cp -- "$4" "$5"; fi; '
            + install
            + 'mkdir -m700 /tmp/runner-sessions; exec php -d session.save_path=/tmp/runner-sessions -S 0.0.0.0:8080 -t "./$2"',
            "runner",
            name,
            entry,
            vendor,
            template,
            destination,
        ],
        source=True,
        entry="/bin/sh",
        extras=extras,
    )
    sb.primary = ("application", 8080)
    sb.info["services"][-1].update(entry=str(Path(entry) / "index.php"), port=8080)
    if profile:
        service = sb.info["services"][-1]
        service["stages"] = ["install","migrate","serve"]
    try:
        sb.gateway()
    except Exception:
        if profile:
            sb.info["php_initialization"]["state"] = "unconfirmed"
        raise
    finally:
        if profile:
            sb.pending_overlay = None
    if profile:
        from .laravel_vite import confirm

        sb.info["php_initialization"]["state"] = "service_responded"
        confirm(sb, service, frontend)
    state = dict(framework="php", roles=[], paths=[])
    sb.info["state"] = state
    if configs:
        import httpx

        from .web_discovery import Installer

        with httpx.Client(
            base_url=sb.origin, trust_env=False, follow_redirects=False, timeout=30
        ) as client:
            Installer.setup(sb, state, client)
