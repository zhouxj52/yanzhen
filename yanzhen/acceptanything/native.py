"""Freeze inputs at intake. Execute only the reviewed snapshot in a disposable container."""

import hashlib
import subprocess
import json
import os
from pathlib import Path
import re
import tempfile
import tomllib

from ..settings import ROOT
from ..verifyagent.projects import directory_files, save_project
from ..verifyagent.source_flow import copy_snapshot
from ..verifyagent.source_runner import docker, workspace
from ..verifyagent.security import Redactor
from .formats import junit, require, xml_data
from .remote import checkout


# Type-level failures, excluding module resolution and toolchain configuration.
TYPE_DIAGNOSTICS = frozenset(
    {
        "TS2322",
        "TS2345",
        "TS2353",
        "TS2367",
        "TS2554",
        "TS2741",
        "TS2769",
        "TS2739",
        "TS18047",
        "TS18048",
    }
)


def python_manifest(raw):
    """Same material as the offline runner preparation step, never a shell string."""
    data = tomllib.loads(raw.decode())
    project = data.get("project", {})
    packages = list(project.get("dependencies", []))
    for key, extra in project.get("optional-dependencies", {}).items():
        if re.fullmatch(r"(?i)(test(s|ing)?|dev|ci)", key):
            packages.extend(extra)
    for key, extra in data.get("dependency-groups", {}).items():
        if re.fullmatch(r"(?i)(test(s|ing)?|ci)", key):
            packages.extend(v for v in extra if isinstance(v, str))
    packages.extend(data.get("build-system", {}).get("requires", []))
    if not packages:
        return b""
    packages.extend(["pytest-asyncio", "pytest"])
    return ("\n".join(dict.fromkeys(packages)) + "\n").encode()


def preparation_succeeded(item):
    """A timed-out prerequisite is unknown, even when its return code is null."""
    return (
        type(item.get("exit_code")) is int and item["exit_code"] == 0
        and (item.get("record") or {}).get("observed_directory", True) is True
    )


def prepared(stack, manifest, default):
    if manifest:
        tag = "yz-deps:" + stack + "-" + hashlib.sha256(manifest).hexdigest()[:12]
        if getattr(docker("image", "inspect", tag, check=False), "returncode", 1) == 0:
            return tag
    return default


def intake(location, kind, ref, directory, anonymous=False):
    revision = []
    if location == "@sample":
        files = {
            "sample/holdout.py": (
                ROOT / "examples/verifyagent/holdout.py"
            ).read_bytes(),
            "sample/app.py": (ROOT / "examples/verifyagent/app.py").read_bytes(),
            "test_baseline.py": (
                ROOT / "scripts/fusion-runner/baseline.py"
            ).read_bytes(),
        }
        provenance = dict(
            repository="examples/verifyagent",
            baseline="scripts/fusion-runner/baseline.py",
        )
        source_kind = "sample"
    elif location.startswith("https://"):
        files, provenance = checkout(
            directory, location, kind, ref, **({"anonymous": True, "revision": revision} if anonymous else {})
        )
        source_kind = "git"
    else:
        files = directory_files(location, bounded=False)
        provenance = dict(repository=str(Path(location).resolve()))
        source_kind = "directory"
    project = save_project(files, source_kind, provenance)
    result = {
        k: project[k] for k in ("id", "source_sha256", "provenance", "stacks", "files")
    }
    python = any(
        f.endswith(".py")
        and (Path(f).name.startswith("test_") or f.endswith("_test.py"))
        for f in files
    )
    from .python_package import pytest_files
    python = python or pytest_files(files)
    from .restoration import js_unit, node_imports
    explicit_node = node_imports(files)
    node = any(f.endswith((".test.js", ".test.cjs", ".test.mjs")) for f in files)
    runners = {}
    if revision:
        from .revision import capture
        try:
            result["revision"]=capture(result, provenance, *revision)
        except (OSError, ValueError):
            result["revision_unavailable"]=True
            # Without a verified tree the link remains an explicit omission.
            result["provenance"].get("inputs",{}).pop("internal_links",None)
    py_image = os.getenv("YZ_PYTEST_IMAGE", "yanzhen-python-runner:1")
    node_image = os.getenv("YZ_NODE_IMAGE", "node:22-alpine")
    result["workdirs"] = {}
    result["native_diagnostics"] = 1
    raw = files.get("pyproject.toml", b"")
    try:
        # Legacy prepared images only attest static requirements. Never pick
        # one for an environment whose dependencies or interpreter differ.
        from .python_package import legacy_compatible
        if legacy_compatible(files):
            py_image = prepared("py", python_manifest(raw), py_image)
    except (TypeError, ValueError, AttributeError):
        runners["invalid-python"] = None
    if "setup.py" in files or b"[build-system]" in raw:
        runners["wheel"] = py_image
    for filename in sorted(files):
        if (
            Path(filename).name != "package.json"
            or "node_modules" in Path(filename).parts
        ):
            continue
        folder = Path(filename).parent
        suffix = (
            ""
            if folder == Path(".")
            else "-" + hashlib.sha256(filename.encode()).hexdigest()[:12]
        )
        try:
            package = json.loads(files[filename])
        except (UnicodeError, ValueError):
            package = None
        if not isinstance(package, dict) or not isinstance(
            package.get("scripts", {}), dict
        ):
            runners["invalid-package" + suffix] = None
        elif package.get("scripts", {}).get("build"):
            key = "npm-build" + suffix
            runners[key] = prepared(
                "js", files.get(str(folder / "package-lock.json")), node_image
            )
            result["workdirs"][key] = folder.as_posix()
        # A subpackage with a separate lock is an independently reproducible test scope.
        if (
            suffix
            and isinstance(package, dict)
            and isinstance(package.get("scripts"), dict)
            and any(
                str(folder / name) in files
                for name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
            )
        ):
            try:
                spec = js_unit(package["scripts"])
            except ValueError:
                spec = None
            if spec:
                tool, args = spec
                key = tool + suffix
                result.setdefault("nested_tests", {})[key] = dict(tool=tool, args=args)
                result["workdirs"][key] = folder.as_posix()
                runners[key] = None
                node = False
    root_test = None
    if "package.json" in files:
        try:
            scripts = json.loads(files["package.json"]).get("scripts", {})
            root_test = scripts.get("test")
            declared = js_unit(scripts)
        except (AttributeError, ValueError, TypeError):
            declared = None
        if declared:
            tool, args = declared
            node = False
            runners[tool] = None
            result["js_arguments"] = args
            result["workdirs"][tool] = "."
        elif isinstance(root_test, str) and root_test:
            from .restoration import node_suites

            suites, partial = node_suites(json.loads(files["package.json"])["scripts"])
            if suites:
                node = False
                result["node_suites"] = suites
                for name in suites:
                    runners[name] = None
                    result["workdirs"][name] = "."
            if partial:
                node = False
                runners["unsupported-js"] = None
        elif root_test:
            node = False
            runners["unsupported-js"] = None
    if python:
        from .python_package import async_tests, capture_plugins

        capture_plugins(result)
        result["pytest_options"] = []
        if (
            not any(
                f in files
                for f in ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "setup.cfg", "tox.ini")
            )
            and b"[tool.pytest" not in raw
        ):
            result["pytest_options"] += ["-o", "pythonpath=."]
        # Metadata-bound providers can be conditional on the worker's Python
        # version. Enable them only if that distribution is actually present.
        providers = result.get("pytest_plugins", {}).get("providers", [])
        if "pytest-asyncio" not in providers and async_tests(files):
            result["pytest_options"] += ["-p", "pytest_asyncio.plugin"]
        runners["pytest"] = (
            "yanzhen-python-web-runner:1" if source_kind == "sample" else py_image
        )
        from ..verifyagent.projects import folder

        from .pytest_providers import discover_for_plan

        provider = discover_for_plan(folder(project["id"]) / "source")
        if provider:
            result["pytest_providers"] = provider
    if explicit_node and not result.get("node_suites") and not root_test:
        covered = [Path(result["workdirs"][k]) for k in result.get("nested_tests", {})]
        outside = [f for f in explicit_node if not any(Path(f).is_relative_to(d) for d in covered)]
        if outside:
            result["node_entries"] = outside
            node = True
    if node:
        runners["node"] = os.getenv("YZ_NODE_IMAGE", "node:22-alpine")
    result["runners"] = {}
    for name, tag in runners.items():
        if not tag:
            result["runners"][name] = None
            continue
        image = (
            docker(
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                tag,
                capture=True,
                check=False,
            )
            .stdout.decode()
            .strip()
        )
        result["runners"][name] = (
            image if re.fullmatch("sha256:[0-9a-f]{64}", image) else None
        )
    if not (python or node or root_test or result.get("nested_tests")):
        result["runners"]["undetected"] = None
    return result


def fixture_plugins(root, *, snapshot=None):
    """Enable only requested fixture providers in the networkless test worker.

    Environment, mock and HTTP fixtures affect test semantics. CI formatting,
    automatic retries and worker replication are not test prerequisites.
    """
    manifest = root / "pyproject.toml"
    try:
        meta = tomllib.loads(manifest.read_text()) if manifest.is_file() else {}
        project = meta.get("project", {})
        from .python_layout import FIXTURE_PROVIDERS
        groups = [project.get("dependencies", [])]
        for table in (project.get("optional-dependencies",{}),meta.get("dependency-groups",{})):
            groups.extend(table.get(group,[]) for group in ("test","tests","testing","e2e","dev","development"))
        requested = {
            m[1].lower().replace("_", "-")
            for group in groups
            if isinstance(group, list)
            for item in group
            if isinstance(item, str) and (m := re.match(r"^\s*([A-Za-z0-9._-]+)", item))
        }
    except (ValueError, AttributeError, TypeError):
        return []
    if any((root / f).is_file() for f in ("requirements.txt", "requirements/base.txt")):
        from .python_layout import read_requirements
        from packaging.requirements import Requirement
        from packaging.utils import canonicalize_name

        try:
            declared = read_requirements(snapshot or root, root, runtime=True)
            requested.update(
                canonicalize_name(Requirement(line).name) for line in declared.lines
            )
        except (OSError, ValueError):
            pass
    return [p for name, p in FIXTURE_PROVIDERS.items() if name in requested]


def django_pytest(source, subdir, default):
    """Resolve tests inside the selected app and its own dependency boundary."""
    from .python_layout import owner

    require(
        re.fullmatch(r"[\w./-]+", subdir)
        and not Path(subdir).is_absolute()
        and ".." not in Path(subdir).parts,
        "测试声明路径不合法",
    )
    app = source / subdir
    parent = owner(source, app)
    folders = [app]
    while folders[-1] != parent:
        folders.append(folders[-1].parent)

    def local(file):
        return (
            file.is_file()
            and not file.is_symlink()
            and file.resolve().is_relative_to(parent.resolve())
        )

    module = next(
        (
            name
            for folder in folders
            for name in ("tests.test_settings", "tests.settings", "test_settings")
            if local(folder / (name.replace(".", "/") + ".py"))
        ),
        default,
    )
    options = [
        "-p",
        "pytest_django.plugin",
        *(
            part
            for name in fixture_plugins(parent, snapshot=source)
            for part in ("-p", name)
        ),
        "--ds=" + module,
        "-o",
        "addopts=",
        "--continue-on-collection-errors",
    ]
    # The selected cwd collects tests/ and ancestor conftest.py files,
    # never sibling projects' tests/conftest.py.
    configs = [app / "tests/conftest.py", *(f / "conftest.py" for f in folders)]
    if any(
        local(file)
        and re.search(
            r"""addoption\(\s*["']--sqlite["']""", file.read_text(errors="replace")
        )
        for file in configs
    ) and any(
        doc.suffix in (".rst", ".md")
        and local(doc)
        and "--sqlite" in doc.read_text(errors="replace")
        for folder in folders
        for doc in (folder / "docs").rglob("*")
    ):
        options.append("--sqlite")

    # Put the same nearest-first lookup order on the worker import path.
    paths = []
    for folder in folders:
        relative = folder.relative_to(source).as_posix()
        paths.append("/tmp/project" if relative == "." else "/tmp/project/" + relative)
    return options, paths


def build_issue(raw, code, resources):
    """Separate shell launch failures from application test failures, without raw logs."""
    from .runtime import diagnostic

    if resources.get("oom_kill_delta", 0) > 0:
        return "构建期间容器发生内存不足终止事件"
    if re.search(rb"(?i)\b(?:getaddrinfo (?:EAI_AGAIN|ENOTFOUND)|temporary failure in name resolution)\b",raw):
        return "隔离构建依赖外部域名解析，未能取得资源"
    if code in (137, 143):
        return "构建进程被信号终止，检查容器资源和日志"
    if re.search(rb"(?m)^(?:Error: )?spawn(?:Sync)? git ENOENT\s*$",raw):
        return "构建进程未能启动 Git，请核对工具和工作目录"
    if re.search(rb"(?im)^fatal: not a git repository\b", raw):
        return "构建请求 Git 仓库元数据，当前快照未提供历史"
    if code == 127:
        missing = re.search(
            rb"(?im)^(?:/bin/)?(?:sh|bash): (?:(?:line )?[0-9]+: )?[a-z0-9_.-]+: (?:command )?not found\s*$",
            raw,
        )
        if missing:
            return "构建命令未找到，请核对隔离环境中的开发依赖和可执行路径"
        return "构建进程退出码 127，待核对命令可用性和脚本返回值"
    if code == 126:
        return "构建进程退出码 126，待核对工具执行权限和脚本返回值"
    return diagnostic(raw)


def execute(project, runner, external=(), assets=None, wheel_material=None):
    args = project, runner, external, assets, wheel_material
    from .native_progress import TaskPressure

    try:
        report = _execute(*args)
    except TaskPressure as exc:
        if runner != "pytest" or not exc.evidence.get("collection"):
            raise
        from .pytest_recovery import recover

        # Each replay gets its own workspace after the previous one has closed.
        return recover(exc, lambda interval: _execute(*args, pytest_interval=interval))
    if runner.startswith("phpunit-") and report.get("format") == "phpunit-partial":
        from .laravel_tests import supplement

        # _execute has exited its workspace and database context. Each approved
        # suite gets an independent copy, probe, cache and container.
        supplement(report, project["phpunit_scope"], lambda name: _execute(*args, php_suite=name))
    return report


def _execute(project, runner, external=(), assets=None, wheel_material=None, *, php_suite=None, pytest_interval=None):
    image = project["runners"][runner]
    task = runner
    nested = project.get("nested_tests", {}).get(task)
    if nested:
        runner = nested["tool"]
        project = {**project, "js_arguments": nested["args"]}
    module = project.get("go_modules", {}).get(task)
    if module is not None:
        runner = "go-test"
    node_suite = project.get("node_suites", {}).get(runner)
    php = runner.startswith("phpunit-")
    django = runner == "django-test"
    direct = django and project.get("django_command")
    if django and not direct:
        runner = "pytest"
    require(runner != "undetected", "未匹配可执行的源码自测入口，源码自测未覆盖")
    require(
        not runner.startswith("invalid-package"),
        "package.json 无法解析，请检查项目声明",
    )
    require(runner != "unsupported-js", "无法等价执行项目声明的测试命令")
    require(image, "缺少隔离镜像，请准备 " + runner + " 执行环境")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)
        copy_snapshot(
            dict(project=project["id"], source_sha256=project["source_sha256"]), source
        )
        for name in (
            project.get("provenance", {}).get("inputs", {}).get("executable", [])
        ):
            (source / name).chmod(0o755)
        from .git_links import stage as stage_links
        restored_links = stage_links(project, source)
        extra_files = {"git_links": restored_links} if restored_links else {}
        source.chmod(0o755)
        mixed = runner == "wheel" and bool(project.get("wheel_toolchain"))
        metadata_step = None
        if django and wheel_material:
            from .python_node import materialize
            metadata_step = materialize(source, project, wheel_material)
        catalogs = []
        if runner in {"wheel", "pytest", "django-test"}:
            from .restoration import compile_catalogs

            try:
                application = None
                if django or project.get("django_settings"):
                    application = source / project.get("workdirs", {}).get("django-test", ".")
                compile_catalogs(source, catalogs, django_app=application)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                catalogs.append(dict(stack="gettext", status="blocked"))
        static = []
        embedded = None
        if module is not None:
            from .module_suites import verify
            verify(source, task, module, project["workdirs"][task], image)
        if runner == "go-test" and assets:
            from .assets import restore_embed
            embedded = restore_embed(*assets, source)
        if django and assets:
            from .native_services import copy_assets
            static=copy_assets(*assets,source)
        if django:
            for directory in project.get("runtime_directories", []):
                folder = (source / directory).resolve()
                require(folder.is_relative_to(source.resolve()), "临时数据目录越界")
                folder.mkdir(parents=True, exist_ok=True)
        revision_info = None
        if runner in {"pytest", "django-test"} and project.get("revision"):
            from .revision import restore
            revision_info = restore(project,source)
        from .assets import angular_bundle, member_build, needs_build_volume
        from . import web_delivery

        subdir = project.get("workdirs", {}).get(task, ".")
        yarn = False
        if runner.startswith("npm-build") or runner in {"node-test","jest","vitest"}:
            manifest=source / subdir / "package.json"
            if manifest.is_file():
                package=json.loads(manifest.read_bytes())
                yarn = str(package.get("packageManager","")).startswith("yarn@") or (manifest.parent / "yarn.lock").is_file()
                if yarn:
                    from .classic_yarn import material
                    material(manifest.parent,manifest.read_bytes())
        if runner.startswith("npm-build"):
            from . import npm_build_tools

            extra_files.update(npm_build_tools.receipt(project, task, source, subdir, image))
        delivery = web_delivery.native(source,subdir,project) if runner.startswith("npm-build") else None
        distributed = runner.startswith("npm-build") and member_build(source, subdir)
        parallel_bundle=runner.startswith("npm-build") and needs_build_volume(source,subdir)
        # Jest module and transform resolution uses real paths. Preserve a materialized
        # tree for standalone locked suites rather than resolving files under /deps.
        local_modules=runner=="jest" and not (nested and nested.get("workspace")) and any(
            (source/subdir/name).is_file() for name in ("package-lock.json","yarn.lock","pnpm-lock.yaml"))

        angular = runner.startswith("npm-build") and bool(
            angular_bundle(source, subdir)
        )
        from .native_services import isolated_database, isolated_pytest
        providers = project.get("pytest_providers") if task == "pytest" else None
        if providers:
            from .pytest_providers import discover_for_plan
            require(
                subdir == "." and providers.get("services")
                and providers == discover_for_plan(source)
                and not project.get("local_suites", {}).get(task),
                "原生测试服务存在歧义或与冻结快照不符",
            )
        from .configuration import django_ci_flags
        flags=django_ci_flags(source/subdir,project["django_settings"]) if django else {}
        bind_db = django and not (direct and project.get("django_test_profile"))
        php_profile = project.get("php_profile") if php else None
        laravel = php_profile and php_profile.get("kind")=="artisan_test"
        laravel_sqlite = bool(laravel and php_profile.get("database") == "sqlite")
        pest_events = bool(laravel and php_profile.get("pest"))
        php_scope = project.get("phpunit_scope") if laravel_sqlite else None
        require(php_suite is None or php_scope, "缺少确认过的分套件")
        if laravel:
            from . import laravel_tests, environments
            suites=environments.php_suites(source)
            require(subdir=="." and project["php_suites"]==suites and runner in suites
                    and php_profile == laravel_tests.identify(source,suites), "测试数据库声明与快照不符")
            if php_scope is not None:
                require(php_scope == laravel_tests.phpunit_scope(source, php_profile), "PHPUnit 配置或测试范围已变化")
            if laravel_sqlite:
                require("db_clients" not in project and task not in project.get("local_suites", {}),
                        "SQLite 原生套件不得复用关联服务")
        elif php_profile:
            from . import symfony_runtime
            require(php_profile in symfony_runtime.options(source), "PHP 配置与快照不符")
        from . import build_cache, local_suites
        database = isolated_pytest(project, providers) if providers else isolated_database(
            project,source/subdir,bind_db, **({"php_profile":php_profile} if php_profile else {}))
        go_budget = {} if runner == "go-test" else None
        pytest_budget = {} if runner == "pytest" else None
        with local_suites.start(source, project, task) as trial, build_cache.prepare(source / subdir, enabled=runner.startswith("npm-build")) as (mount, web_assets), database as db, workspace(
            source,
            image,
            private_network=db["network"] if db else None,
            **({"loopback":trial["container"], "shared":trial["shared"]} if trial else {}),
            go_compile=runner == "go-test",
            **({"go_budget": go_budget} if go_budget is not None else {}),
            **({"pytest_budget": pytest_budget} if pytest_budget is not None else {}),
            **({"php_events": True} if pest_events else {}),
            **({"vitest_events": True} if runner=="vitest" else {}),
            long_tests=runner in {"pytest", "vitest"} or django or bool(providers) or bool(php_profile) or runner=="go-test"
            or isinstance(node_suite, dict)
            or bool(nested and nested.get("workspace"))
            or runner.startswith("npm-build"),
            large_build=mixed or angular or distributed or bool(mount or delivery) or parallel_bundle or local_modules,
            watch_build=runner.startswith("npm-build"),
            **({"build_cache": mount} if mount else {}),
            node_compile=runner.startswith("npm-build")
            or nested is not None
            or node_suite is not None,
            compile_tools=runner in {"pytest","wheel"} or mixed or bool(providers) or node_suite is not None
            or runner.startswith("npm-build")
            or php
            or django
            or runner in {"go-test", "tap", "jest", "vitest", "mocha"},
            pytest_events=(ROOT / "scripts/fusion-runner/django_result.py")
            if direct
            else (ROOT / "scripts" / "fusion-runner" / "yz_subtests.py")
            if runner == "pytest"
            else None,
        ) as container:
            cwd = subdir
            if django and not direct:
                from .python_layout import django_test_root
                cwd = django_test_root(source, source / subdir).relative_to(source).as_posix()
            base = "/tmp/project" if cwd == "." else "/tmp/project/" + cwd
            common = (
                "exec",
                "-e",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
                "-w",
                base,
                container,
            )
            if yarn:
                docker(*common,"sh","-ec","cmp /deps/package.json package.json; cmp /deps/yarn.lock yarn.lock")
            if (
                runner in {"pytest", "wheel"}
                and (source / "pyproject.toml").exists()
                and re.search(
                    r"(?i)hatch-vcs|setuptools.scm",
                    (source / "pyproject.toml").read_text(errors="replace"),
                )
            ):
                version = "0+snapshot." + project["source_sha256"][:12]
                common = (
                    "exec",
                    "-e",
                    "SETUPTOOLS_SCM_PRETEND_VERSION=" + version,
                    *common[1:],
                )
            feature_env = []
            if direct and project.get("django_test_profile"):
                from .configuration import django_test_profile

                profile = django_test_profile(source / subdir)
                require(
                    profile and profile == project["django_test_profile"],
                    "自测配置未能在快照中复核",
                )
                common = (
                    "exec",
                    "-e",
                    "DJANGO_SETTINGS_MODULE=" + profile["module"],
                    *common[1:],
                )
            elif django:
                from .configuration import django_storage

                storage = django_storage(source / subdir, project["django_settings"])
                from .native_features import features
                feature_env = features(source, source / subdir, project["django_settings"], storage or {})
                if flags:
                    feature_env = [f for f in feature_env if f["variable"] != flags["variable"]]
                if feature_env:
                    common = ("exec", *(part for row in feature_env
                                       for part in ("-e", row["variable"] + "=" + row["value"])), *common[1:])
                if storage:
                    common = (
                        "exec",
                        *(
                            arg
                            for name, value in storage.items()
                            for arg in ("-e", name + "=" + value)
                        ),
                        *common[1:],
                    )
                elif db:
                    common=("exec","-e","DATABASE_URL="+db["url"],*common[1:])
            secret_file = site_profile = None
            if django:
                from .django_recovery import autonomous_secret_file, site_variable, temporary_paths
                from .native_features import loopback_site
                if not direct:
                    secret_file=autonomous_secret_file(source/subdir,project["django_settings"])

                writable = temporary_paths(source / subdir, project["django_settings"])
                if site := site_variable(source / subdir, project["django_settings"]):
                    if not direct:
                        site_profile=loopback_site(source,site,storage or {})
                    writable[site] = site_profile["value"] if site_profile else "http://127.0.0.1:8000"
                common = ("exec", *(arg for name, value in writable.items()
                                     for arg in ("-e", name + "=" + value)), *common[1:])
            if flags:
                common=("exec","-e",flags["variable"]+"="+flags["value"],*common[1:])
            if runner == "go-test":
                if trial:
                    common = ("exec", *trial["client"], *common[1:])
                from ..verifyagent.go_budget import COMMAND
                from .native_progress import go_execute

                require(go_budget, "Go 测试缺少隔离工作区预算")
                common = (
                    "exec", "-e", f"GOMEMLIMIT={go_budget['gomemlimit_mib']}MiB",
                    "-e", f"GOMAXPROCS={go_budget['gomaxprocs']}", *common[1:],
                )
                command = list(COMMAND)
                try:
                    result = go_execute(container, common, command, image, budget=go_budget)
                except ValueError as exc:
                    cause = exc.__cause__
                    if not isinstance(cause, subprocess.TimeoutExpired) or not hasattr(cause, "go_report"):
                        raise
                    result = cause.go_report
                if embedded:
                    result["embedded"] = embedded
                if module is not None:
                    result.update(module=module, workdir=subdir)
                if trial:
                    result.update(preparation=[dict(command=["local","service"],exit_code=0,record=trial["facts"])])
                result.update(extra_files)
                return result
            builds = {
                "wheel": (
                    "python",
                    "-P",
                    "-m",
                    "pip",
                    "wheel",
                    "--no-build-isolation",
                    "--no-index",
                    "--no-deps",
                    "--wheel-dir",
                    "/tmp/wheels",
                    ".",
                ),
                "npm-build": ("npm", "--offline", "--no-audit", "run", "build"),
            }
            name = "npm-build" if runner.startswith("npm-build") else runner
            if name in builds:
                command = builds[name]
                prerequisites = [
                    dict(command=["gettext", "compile"], exit_code=int(c.get("status") == "blocked"), record=c)
                    for c in catalogs
                ]
                if mixed:
                    seed = docker(*common, "cp", "-R", "/opt/npm-seed", "/tmp/yz-npm", timeout=150, check=False)
                    prerequisites.append(dict(command=["npm", "offline-cache"], exit_code=seed.returncode,
                                              manifest=project["wheel_toolchain"]))
                if name == "npm-build":
                    from .pnpm import prepare_members
                    from .assets import build_command, mount_modules, build_env

                    common = (
                        "exec",
                        *build_env(workspace_copy=distributed and not (mount or delivery or parallel_bundle)),
                        *common[1:],
                    )
                    from . import bun

                    if bun.is_bun(source / subdir):
                        command, prerequisites = bun.prepare_native(
                            source, subdir, container, image
                        )
                    else:
                        command = build_command(source, subdir)
                        mount_modules(source, subdir, common, shared=angular)
                        prerequisites = prepare_members(source, subdir, container)
                        from . import build_steps
                        prerequisites.extend(build_steps.prepare(source,subdir,common))
                if mount or delivery or parallel_bundle:
                    options=build_cache.build_env(mount, large=True)
                    for k,v in (delivery or {}).get("env",{}).items():
                        options+=("-e", k+"="+v)
                    common = ("exec", *options, "-e", "NUXT_TELEMETRY_DISABLED=1", *common[1:])
                from .runtime_observation import memory_events, compare

                from .build_progress import Watch
                watch = Watch(container, base) if name=="npm-build" else None
                before = memory_events(container)
                proc = docker(
                    *common,
                    "sh",
                    "-c",
                    '"$@" 2>&1' if watch else '"$@" >/tmp/build.out 2>&1',
                    "build",
                    *command,
                    timeout=600 if watch or mixed else 90,
                    **({"progress": watch, "capture": True} if watch else {}),
                    check=False,
                )
                resources = compare(before, memory_events(container))
                raw = proc.stdout[:65536] if watch and getattr(proc,"stdout",None) is not None else docker(
                    "exec",
                    container,
                    "head",
                    "-c",
                    "65536",
                    "/tmp/build.out",
                    capture=True,
                    check=False,
                ).stdout
                lines = raw.decode(errors="replace")
                if name == "npm-build":
                    extra_files.update(npm_build_tools.notices(raw))
                diagnostics = re.findall(
                    r"^([\w./-]+\(\d+,\d+\)): error (TS\d+):", lines, re.MULTILINE
                )
                # A known type mismatch is a failed build. A missing runner, import,
                # killed process or unknown exit remains an execution gap.
                prepared = all(
                    type(step.get("exit_code")) is int and step["exit_code"] == 0
                    for step in prerequisites
                )
                mismatch = (
                    prepared
                    and not resources.get("oom_kill_delta", 0)
                    and name == "npm-build"
                    and proc.returncode in (1, 2)
                    and bool(diagnostics)
                    and len(diagnostics) == lines.count("error TS")
                    and all(code in TYPE_DIAGNOSTICS for _, code in diagnostics)
                )
                ok = (
                    prepared
                    and proc.returncode == 0
                    and not resources.get("oom_kill_delta", 0)
                )
                produced = {}
                if ok and wheel_material is not None and name == "wheel":
                    from .python_node import capture
                    try:
                        produced["distribution"] = capture(container, source, project, wheel_material)
                    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
                        produced["distribution_gap"] = type(exc).__name__
                return dict(
                    format="build",
                    **extra_files,
                    **produced,
                    preparation=prerequisites,
                    shared_dependencies=angular,
                    scratch="anonymous_volume" if mixed or angular or distributed or mount or delivery or parallel_bundle else "tmpfs",
                    **({"delivery":delivery} if delivery else {}),
                    **({"worker_budget":build_cache.worker_budget()} if mount or delivery or parallel_bundle else {}),
                    **({"build_cache": web_assets} if web_assets else {}),
                    **({"build_progress": watch.receipt()} if watch else {}),
                    resources=resources,
                    diagnostic=None
                    if ok or mismatch
                    else "前置构建未成功，当前构建结果不可判定"
                    if not prepared
                    else build_issue(raw, proc.returncode, resources),
                    workdir=subdir,
                    complete=ok or mismatch,
                    metrics={"tests.failed": int(mismatch)},
                    tests=[
                        dict(
                            id=runner,
                            name=runner,
                            status="passed"
                            if ok
                            else "failed"
                            if mismatch
                            else "error",
                            detail=" · ".join(
                                Redactor()(file) + " " + code
                                for file, code in diagnostics[:10]
                            ),
                        )
                    ],
                    exit_code=proc.returncode,
                    command=list(command),
                    image=image,
                    output_prefix_sha256=hashlib.sha256(raw).hexdigest(),
                )
            preparation = [
                dict(
                    command=["gettext", "compile"],
                    exit_code=int(c.get("status") == "blocked"),
                    record=c,
                )
                for c in catalogs
            ]
            if metadata_step:
                preparation.append(metadata_step)
            if trial:
                preparation.append(dict(command=["local","service"],exit_code=0,record=trial))
            if revision_info:
                preparation.append(dict(command=["git","revision"],exit_code=0,record=revision_info))
            if site_profile:
                preparation.append(dict(command=["ci","origin"],exit_code=0,record=site_profile))
            if secret_file:
                preparation.append(dict(command=["django","file-default"],exit_code=0,
                                        record=dict(scope="native-only",variable=secret_file,
                                                    supplied_by="application")))
            if django:
                for profile in feature_env:
                    preparation.append(dict(command=["ci","feature"],exit_code=0,record=profile))
            if django and not direct and any(k.endswith("STATIC_ROOT") for k in writable):
                from .native_services import collect_static
                collected = collect_static(source / subdir, project["django_settings"], common, writable)
                if collected:
                    preparation.append(collected)
            if static:
                from ..verifyagent.schema import digest
                preparation.append(dict(command=["static","restore"],exit_code=0,record=dict(count=len(static),manifest=digest(static))))
            if db:
                if laravel:
                    from . import database_clients
                    database_clients.bind(project, runner, db)
                operation = ["pytest", "providers"] if providers else ["database", "temporary"]
                preparation.append({"command": operation, "exit_code": 0, "record": db["evidence"]})
            xpass = []
            events = b"{}"
            summary_tail = b""
            if direct:
                from .environments import django_command
                require(django_command(source, source / subdir) == project["django_command"],
                        "Django 测试声明已改变")
                common = (
                    "exec",
                    "-e",
                    "PYTHONPATH=/runner:" + base + ":" + base + "/src:/tmp/project:/tmp/project/src",
                    *common[1:],
                )
                command = (
                    "python",
                    "manage.py",
                    "test",
                    "--testrunner=yz_subtests.Runner",
                    "--noinput",
                    "--verbosity=0",
                )
            elif php:
                binary = "phpunit"
                if not (php_profile or db or trial) and cwd == ".":
                    from .php_test_service import php_test_peer, launch

                    peer = php_test_peer(source, project["php_suites"][runner])
                    if peer:
                        preparation.append(launch(docker, container, peer))
                        extra_files["php_test_peer"] = "php-test-peer/v1"
                if laravel:
                    common, receipt = laravel_tests.prepare(
                        common, php_profile, db, docker, image=image
                    )
                    preparation.append(receipt)
                    binary = "vendor/bin/pest" if php_profile.get("pest") else "vendor/bin/phpunit"
                elif php_profile:
                    import secrets
                    values = symfony_runtime.environment(
                        php_profile, db["secret"] if db else secrets.token_hex(20), native=True)
                    # The test bootstrap may launch the framework in a second
                    # PHP interpreter. Both use the same bounded scratch ini.
                    values["PHP_INI_SCAN_DIR"] = ":/tmp/yz-php"
                    common = ("exec", *(v for key,value in values.items() for v in ("-e",key+"="+value)),
                              *common[1:])
                    setup = ("mkdir -p /tmp/yz-php; echo memory_limit=768M > /tmp/yz-php/runner.ini; "
                             + symfony_runtime.install(dev=True) + symfony_runtime.MIGRATE)
                    process = docker(*common, "sh", "-ec", setup, "runner","","public","vendor",
                                     check=False, capture=True, timeout=240)
                    require(process.returncode == 0, "PHPUnit 隔离加载器或迁移准备失败")
                    preparation.append(dict(command=["php","bin/console","doctrine:migrations:migrate"],
                                            exit_code=process.returncode))
                    binary = "vendor/bin/phpunit"
                command = (
                    binary,
                    "--do-not-cache-result",
                    "--configuration",
                    project["php_suites"][runner],
                    "--log-junit",
                    "/tmp/result.xml",
                    *(("--log-events-text", "/tmp/yz-php-events") if pest_events else ()),
                )
                if php_scope:
                    command = laravel_tests.phpunit_command(php_scope, php_suite)
            elif runner in {"jest", "vitest"}:
                binary = "node_modules/.bin/" + runner
                if nested and nested.get("workspace"):
                    from .assets import mount_modules

                    from .pnpm import prepare_members

                    mount_modules(source, subdir, common)
                    preparation.extend(prepare_members(source, subdir, container))
                    if nested.get("vm_modules"):
                        common = (
                            "exec",
                            "-e",
                            "NODE_OPTIONS=--experimental-vm-modules",
                            *common[1:],
                        )
                    if nested.get("test_env"):
                        common = ("exec", "-e", "NODE_ENV=test", *common[1:])
                    if docker(*common, "test", "-x", binary, check=False).returncode:
                        binary = "/tmp/project/node_modules/.bin/" + runner
                        require(
                            docker(
                                *common, "test", "-x", binary, check=False
                            ).returncode
                            == 0,
                            "锁定工作区未安装 " + runner + "，测试未执行",
                        )
                elif local_modules:
                    from .assets import mount_modules
                    mount_modules(source,subdir,common)
                elif runner == "vitest":
                    docker(*common, "cp", "-R", "/deps/node_modules", ".", timeout=90)
                else:
                    docker(*common, "ln", "-s", "/deps/node_modules", "node_modules")
                from . import test_tools
                test_tools.check(runner,binary,base,container,common,source/subdir,image,docker,
                    supplemental=bool(local_modules and not project.get("js_arguments") and not db))
                arguments = project.get("js_arguments", [])
                if runner == "jest":
                    arguments = local_suites.suite_args(source / subdir, arguments)
                command = [binary, *arguments]
                if runner == "jest":
                    command += ["--runInBand", "--json", "--outputFile=/tmp/result.xml"]
                else:
                    command += [
                        "run",
                        "--maxWorkers=2",
                        "--reporter=junit",
                        "--reporter=/runner/vitest-progress.mjs",
                        "--outputFile=/tmp/result.xml",
                    ]
            elif runner == "mocha":
                docker(*common, "ln", "-s", "/deps/node_modules", "node_modules")
                command = (
                    "node_modules/.bin/mocha",
                    *project.get("js_arguments", []),
                    "--reporter",
                    "xunit",
                    "--reporter-option",
                    "output=/tmp/result.xml",
                )
            elif runner == "tap":
                docker(*common, "ln", "-s", "/deps/node_modules", "node_modules")
                command = (
                    "node_modules/.bin/tap",
                    *project.get("js_arguments", []),
                    "--no-coverage",
                    "--reporter=xunit",
                )
            elif runner == "pytest":
                paths = ["/runner"]
                if django:
                    options, prefixes = django_pytest(
                        source, subdir, project["django_settings"]
                    )
                    paths.extend(prefixes)
                    project = {**project, "pytest_options": options}
                    if "--sqlite" in options:
                        common = (
                            "exec",
                            "-e",
                            "DATABASE_ENGINE=django.db.backends.sqlite3",
                            "-e",
                            "DATABASE_NAME=:memory:",
                            *common[1:],
                        )
                    common = (
                        "exec",
                        "-e",
                        "SECRET_KEY=ephemeral-test-only",
                        *(
                            value
                            for k, v in project.get("django_bindings", {}).items()
                            if k != secret_file and v in {"hosts", "secret"}
                            and re.fullmatch(
                                r"[A-Z][A-Z0-9_]*(SECRET_KEY|ALLOWED_HOSTS)", k
                            )
                            for value in (
                                "-e",
                                k
                                + "="
                                + (
                                    "testserver,localhost"
                                    if v == "hosts"
                                    else "ephemeral-test-only"
                                ),
                            )
                        ),
                        "-e",
                        "ALLOWED_HOSTS=testserver,localhost",
                        *common[1:],
                    )
                from .python_package import bound_plugins, pytest_options

                from .harness_build import declared as generated_module
                plugins = None if django else bound_plugins(project, source)
                if (
                    not django
                    and ((source / "src").is_dir() or (plugins and plugins["local"]) or generated_module(source))
                    and "wheel" in project["runners"]
                ):
                    # Several src-layout packages resolve their version via distribution metadata.
                    install = [
                        "python",
                        "-P",
                        "-m",
                        "pip",
                        "install",
                        "--disable-pip-version-check",
                        "--no-build-isolation",
                        "--no-index",
                        "--no-deps",
                        "--target",
                        "/tmp/installed",
                        ".",
                    ]
                    ready = docker(*common, *install, check=False, timeout=60)
                    preparation.append(
                        dict(command=install, exit_code=ready.returncode)
                    )
                if plugins:
                    options = pytest_options(docker, common, plugins, project.get("pytest_options", []), preparation)
                    project = {**project, "pytest_options": options}
                    if plugins["local"]:
                        # Only forward checked-in modules whose installed entry
                        # points matched the frozen source. Never enable ambient autoload.
                        child = ",".join(plugins["local"][k] for k in sorted(plugins["local"]))
                        common = ("exec", "-e", "YZ_PYTEST_CHILD_MODULES=" + child, *common[1:])
                        extra_files["child_pytest_modules"] = child.split(",")
                # A dynamic version module is generated inside the wheel. A
                # regular package in the source tree would hide this installed
                # version. Prefer the complete wheel on its declared build path.
                if not django and generated_module(source) and "wheel" in project["runners"]:
                    require(ready.returncode == 0, "离线打包未生成声明的版本模块")
                    paths.append("/tmp/installed")
                paths.extend(("/tmp/project", "/tmp/project/src", "/tmp/installed"))
                common = (
                    "exec",
                    "-e",
                    "PYTHONPATH=" + ":".join(dict.fromkeys(paths)),
                    *common[1:],
                )
                command = (
                    "python",
                    "-P",
                    "-m",
                    "pytest",
                    "-q",
                    *project.get("pytest_options", []),
                    "-rX",
                    "-p",
                    "yz_subtests",
                    "--junitxml=/tmp/result.xml",
                )
            else:
                if node_suite is not None:
                    docker(*common, "ln", "-s", "/deps/node_modules", "node_modules")
                    if project.get("runners", {}).get("npm-build") == image:
                        proc = docker(
                            *common,
                            "npm",
                            "--offline",
                            "--no-audit",
                            "run",
                            "build",
                            timeout=210 if isinstance(node_suite, dict) else 90,
                            check=False,
                        )
                        require(not proc.returncode, "隔离测试前构建未完成")
                        preparation.append(
                            dict(
                                exit_code=0,
                                command=[
                                    "npm",
                                    "--offline",
                                    "--no-audit",
                                    "run",
                                    "build",
                                ],
                            )
                        )
                if isinstance(node_suite, dict):
                    entry = source / node_suite["executable"]
                    require(
                        entry.resolve().is_relative_to(source.resolve())
                        and entry.is_file()
                        and not entry.is_symlink(),
                        "测试入口缺失或不属于固定快照",
                    )
                    command = (
                        "env",
                        *node_suite["env"],
                        "node",
                        node_suite["executable"],
                        *node_suite["flags"],
                        "--test-reporter=junit",
                    )
                else:
                    entries = project.get("node_entries", []) if task == "node" else []
                    if task == "node" and not entries and not node_suite:
                        # A generic file suffix is not a runner contract. Other frameworks
                        # may use identical names; never hand a whole monorepo to Node.
                        raise ValueError("无法从文件名确认 Node 测试入口，需要 node:test 引用或测试命令")
                    require(all(isinstance(f, str) and not Path(f).is_absolute() and ".." not in Path(f).parts
                                and (source / f).is_file() and not (source / f).is_symlink()
                                and (source / f).resolve().is_relative_to(source.resolve()) for f in entries),
                            "测试文件未绑定快照")
                    command = (
                        "node",
                        "--test",
                        "--test-reporter=junit",
                        "--test-reporter-destination=/tmp/result.xml",
                        *(node_suite or ["./" + f for f in entries]),
                    )
            from .runtime_observation import SuiteInterrupted, memory_events, memory_usage, compare

            run_suite = docker
            suite_before = memory_events(container) if direct or php_profile or isinstance(node_suite, dict) else None
            if runner in {"pytest", "vitest"} or django or pest_events or providers:
                from functools import partial
                from .native_progress import execute as supervised
                run_suite = partial(supervised, container)
            if runner == "mocha":
                # The test suite may print arbitrary text. Keep it separate from xUnit.
                proc = docker(*common, *command, timeout=180, check=False)
            elif runner == "tap":
                proc = docker(
                    *common,
                    "sh",
                    "-c",
                    '"$@" >/tmp/result.xml',
                    "test",
                    *command,
                    timeout=180,
                    check=False,
                )
            elif isinstance(node_suite, dict):
                # A multi-phase wrapper writes the documents sequentially to stdout.
                proc = docker(
                    *common,
                    "sh",
                    "-c",
                    '"$@" >/tmp/result.xml 2>/tmp/test.stderr',
                    "node-tests",
                    *command,
                    timeout=520,
                    check=False,
                )
            elif runner == "pytest":
                if providers:
                    from .native_services import pytest_environment, pytest_report_text
                    common = ("exec", *pytest_environment(db, container, image), *common[1:])
                suite_before = memory_events(container, runner=docker)
                from . import pytest_recovery
                from .native_progress import TaskPressure

                if pytest_interval:
                    bounds = ",".join(map(str, pytest_interval))
                    common = ("exec", "-e", "YZ_PYTEST_INTERVAL=" + bounds, *common[1:])
                try:
                    proc = run_suite(
                        *common,
                        "sh",
                        "-c",
                        '"$@" >/tmp/pytest.log 2>&1',
                        "test",
                        *command,
                        timeout=720 if django or providers else 180,
                        check=False,
                    )
                except TaskPressure as exc:
                    if not django and not providers:
                        manifest = pytest_recovery.collection(container, docker)
                        if manifest:
                            exc.evidence.update(collection=manifest, source_sha256=project["source_sha256"])
                    raise
                # A killed worker may never write JUnit. Record the cgroup
                # before touching any project artifacts or removing the worker.
                resources = compare(suite_before, memory_events(container, runner=docker))
                if pytest_budget:
                    extra_files["pytest_execution"] = dict(
                        protocol="pytest-resources/v1", budget=pytest_budget,
                        usage=memory_usage(container, runner=docker), resources=resources,
                    )
                if proc.returncode in {137, -9} or resources.get("oom_kill_delta"):
                    from .native_progress import completed
                    interrupted = SuiteInterrupted(proc.returncode, resources, completed(container))
                    if pytest_budget:
                        interrupted.evidence["pytest_execution"] = extra_files["pytest_execution"]
                    raise interrupted
                if pytest_interval:
                    extra_files["interval_ids"] = pytest_recovery.read_ids(
                        container, docker, *pytest_interval[:2]
                    )
                events = docker(
                    "exec",
                    container,
                    "head",
                    "-c",
                    "2048",
                    "/tmp/subtest-events.json",
                    capture=True,
                    check=False,
                ).stdout
                summary_tail = docker(
                    "exec",
                    container,
                    "tail",
                    "-c",
                    "2048",
                    "/tmp/pytest.log",
                    capture=True,
                    check=False,
                ).stdout
                summary = docker(
                    "exec",
                    container,
                    "grep",
                    "^XPASS ",
                    "/tmp/pytest.log",
                    capture=True,
                    check=False,
                )
                xpass = [
                    Redactor()(pytest_report_text(db, m[1]) if providers else m[1])[:220]
                    for m in re.finditer(
                        r"^XPASS (.+?)(?: - |$)",
                        summary.stdout.decode(errors="replace"),
                        re.M,
                    )
                ]
            else:
                proc = run_suite(
                    *common,
                    *command,
                    timeout=720 if django else 545 if php_profile or trial else 275 if php or runner == "vitest" else 90,
                    **({"capture": True} if php_scope and php_scope["coverage"] and php_suite is None else {}),
                    check=False,
                )
            if proc.returncode in {137, -9}:
                from .native_progress import completed

                evidence = compare(suite_before, memory_events(container))
                raise SuiteInterrupted(proc.returncode, evidence, completed(container))
            xml = docker(
                "exec",
                container,
                "sh",
                "-c",
                (
                    "test ! -L /tmp/result.xml || exit 43; test -e /tmp/result.xml || exit 42; "
                    "test -f /tmp/result.xml || exit 43; cat /tmp/result.xml"
                    if php_scope
                    else "test -f /tmp/result.xml && test ! -L /tmp/result.xml && cat /tmp/result.xml"
                ),
                capture=True,
                check=False,
                timeout=60,
            )
            if php_scope:
                extra_files["phpunit_worker"] = hashlib.sha256(container.encode()).hexdigest()
            if php_scope and php_suite is None and xml.returncode in (0, 42) and not xml.stdout:
                blocked = laravel_tests.coverage_block(php_scope, proc)
                if blocked:
                    blocked["junit_read_exit"] = xml.returncode
                    if xml.returncode == 0:
                        blocked["junit"] = dict(bytes=0, sha256=hashlib.sha256(b"").hexdigest())
                    return dict(
                        format="phpunit-partial",
                        complete=False,
                        workdir=cwd,
                        image=image,
                        command=list(command),
                        exit_code=proc.returncode,
                        preparation=preparation,
                        phpunit_partial=dict(protocol="phpunit-partial/v1", full=blocked, suites=[]),
                        **extra_files,
                    )
            if xml.returncode or not xml.stdout:
                from .python_package import missing_junit

                raise ValueError(missing_junit(summary_tail if runner == "pytest" else b"", proc.returncode))
    from .node_report import node_reports

    report = (
        node_reports(xml.stdout, proc.returncode)
        if isinstance(node_suite, dict)
        else jest_report(xml.stdout, include_failures=True)
        if runner == "jest"
        else checked_junit(xml.stdout, events, summary_tail, proc.returncode)
    )
    # Native reports are project-controlled. Keep counts, identities and a fingerprint,
    # never stdout, stack traces or user-controlled test data in the public archive.
    if getattr(proc, "observations", None):
        report["progress_events"] = proc.observations
    from .native_evidence import distill

    report.update(extra_files)
    if php_scope and php_scope["coverage"] and php_suite is None:
        output = getattr(proc, "stdout", None) or b""
        warning = re.search(rb"(?m)^(?:\d+\) )?No code coverage driver available(?: that supports line, branch, and path coverage)?\r?$", output)
        if warning:
            report["complete"] = False
            report["phpunit_driver_warning"] = dict(
                warning=warning[0].decode("ascii").strip(),
                output_sha256=hashlib.sha256(output).hexdigest(),
                bytes=len(output),
            )
    if providers:
        for test in report["tests"]:
            for key in ("name", "suite"):
                test[key] = pytest_report_text(db, test[key])
    report["junit_sha256"] = hashlib.sha256(xml.stdout).hexdigest()
    tests = distill(report, project, cwd, () if php_suite is not None else external)
    failed = sum(t["status"] == "failed" for t in tests)
    match = re.search(rb"(\d+) deselected", summary_tail)
    deselected = int(match[1]) if match else 0
    report.update(
        workdir=cwd,
        complete=(
            bool(tests)
            and report.get("complete", True)
            and (not providers or not deselected)
            and report.get("node_exit_consistent", True)
            and all(preparation_succeeded(p) for p in preparation)
            and proc.returncode == int(bool(failed))
            # A fail-fast PHPUnit report contains only tests executed before the stop.
            and not (laravel_sqlite and failed and php_profile["sqlite"]["stop_early"])
            and all(t["status"] in ("passed", "failed") for t in tests)
        ),
        metrics={"tests.failed": failed},
        preparation=preparation,
        deselected=deselected,
        unexpected_passes=xpass,
        exit_code=proc.returncode,
        command=list(command),
        image=image,
    )
    return report


def _go_event(fields):
    event = dict(fields)
    if len(event) != len(fields):
        raise ValueError("Go 事件包含重复字段")
    return event


def go_report(raw, code, command, image, *, resources=None, timeout=None):
    """Only terminal leaves count. Retain parent output when it may be an independent failure."""
    tests = []
    closed = {}
    observed = set()
    public_names = {}
    package_starts = set()
    opened = set()
    started = {}
    active_parent = {}
    # The same test may run sequentially in several configurations. Preserve
    # every started lifetime. A duplicate terminal by itself remains invalid.
    occurrences = {}
    def current(pkg, name):
        return (pkg, name, occurrences.get((pkg, name), 1))
    diagnostic = set()
    packages = {}
    package_failures = set()
    opt_in = {}
    causes = {}
    expected = {}
    observed_delta = {}
    fingerprints = {}
    valid = True
    redact = Redactor()
    output_hash=hashlib.sha256()
    lines = raw.splitlines(keepends=True) if isinstance(raw, bytes) else raw
    for number, line in enumerate(lines, 1):
        output_hash.update(line)
        try:
            row = json.loads(line, object_pairs_hook=_go_event)
            action = row["Action"]
            pkg = row["Package"]
            name = row.get("Test")
            if (
                not isinstance(pkg, str)
                or not pkg
                or (name is not None and (not isinstance(name, str) or not name))
                or not isinstance(row.get("Output", ""), str)
                or action
                not in (
                    "start",
                    "run",
                    "pause",
                    "cont",
                    "pass",
                    "bench",
                    "fail",
                    "output",
                    "skip",
                )
            ):
                valid = False
                continue
            # Invalid identities cannot form a trace or be written as UTF-8.
            pkg.encode()
            if name:
                name.encode()
            row.get("Output", "").encode()
            if action == "start":
                if name is not None or pkg in package_starts or pkg in packages:
                    valid = False
                package_starts.add(pkg)
            if action in ("run", "pause", "cont") and not name:
                valid = False
                continue
            if pkg not in public_names:
                display = redact(pkg)
                if display != pkg or len(display) > 160:
                    display = display[:138] + "…" + hashlib.sha256(pkg.encode()).hexdigest()[:20]
                public_names[pkg] = display
            observed.add(pkg)
            key = current(pkg, name)
            if action in ("pause","cont") and key not in opened:
                valid = False
            # Terminal-only importers can group package and test summaries in
            # either order. Actual streamed runs cannot close after their package.
            if name and pkg in packages and (
                pkg in package_starts or key in started or action == "run"
            ):
                valid = False
            if action == "run" and name:
                if key in opened or (key in closed and key not in started):
                    valid = False
                    continue
                if key in closed:
                    occurrences[pkg, name] = key[2] + 1
                    key = current(pkg, name)
                # Slash-delimited inputs may themselves contain slashes. A
                # completed sibling cannot be a parent of a subsequently run case.
                parent = name
                while "/" in parent:
                    parent = parent.rsplit("/", 1)[0]
                    if current(pkg, parent) in opened:
                        active_parent[key] = current(pkg, parent)
                        break
                opened.add(key)
                started[key] = number
        except (ValueError, KeyError, TypeError, RecursionError):
            valid = False
            continue
        if action == "output" and isinstance(row.get("Output"), str):
            key = current(pkg, name)
            value = row["Output"]
            fingerprints.setdefault(key, hashlib.sha256()).update(value.encode())
            if match := re.fullmatch(
                r"\s*(expected|actual)\s*:\s*(true|false|[1-5][0-9]{2})\s*", value
            ):
                if match[1] == "expected":
                    expected[key] = match[2]
                elif (
                    key in expected
                    and expected[key] != match[2]
                    and expected[key].isdigit() == match[2].isdigit()
                ):
                    observed_delta.setdefault(key, []).append(
                        [expected.pop(key), match[2]]
                    )
            elif key in expected:
                del expected[key]
            if value.strip() and not re.match(
                r"^\s*(?:=== (?:RUN|PAUSE|CONT|NAME)|--- (?:PASS|FAIL|SKIP):)", value
            ):
                diagnostic.add(key)
            for pattern, reason in [
                (
                    r"(?i)no such host|temporary failure in name resolution|network is unreachable|dial (?:tcp|udp).*lookup |no available DNS|could not resolve host|could not contact DNS",
                    "DNS 或网络不可用",
                ),
                (
                    r"(?i)executable file not found|command not found|cannot find package",
                    "缺少工具或依赖",
                ),
                (
                    r"\b[A-Z][A-Z0-9_]{2,99} (?:is not set|must be set|is required|not configured)\b",
                    "缺少测试环境变量",
                ),
                (
                    r"(?i)no space left on device|cannot allocate memory|failed to create new OS thread",
                    "资源不足",
                ),
            ]:
                if re.search(pattern, value):
                    causes[key] = reason
        if action == "output" and (
            m := re.search(
                r"\bset ([A-Z][A-Z_0-9]{1,99})=1 to run\b", row.get("Output", ""), re.I
            )
        ):
            opt_in[key] = "需显式启用 " + m[1]
        if action not in ("skip", "fail", "pass"):
            continue
        if not name:
            if pkg in packages:
                valid = False
                continue
            packages[pkg] = action
        else:
            if key in closed:
                valid = False
                continue
            opened.discard(key)
            if action == "fail":
                package_failures.add(pkg)
            tests.append(
                dict(
                    id="go-" + str(len(tests) + 1),
                    name=redact(row["Test"])[:220],
                    suite=public_names[pkg],
                    status={"pass": "passed", "fail": "failed", "skip": "skipped"}[
                        action
                    ],
                    detail=opt_in.get(key, "")
                    if action == "skip"
                    else "",
                )
            )
            if key[2] > 1:
                tests[-1]["occurrence"] = key[2]
                tests[-1]["previous_terminal"] = closed[pkg, name, key[2] - 1]["id"]
            closed[key] = tests[-1]
            if action == "fail":
                if key in fingerprints:
                    tests[-1]["output_sha256"] = fingerprints[key].hexdigest()
                if key in observed_delta:
                    tests[-1]["observed_deltas"] = observed_delta[key]
                    tests[-1]["detail"] = "、".join(
                        "期望 " + x + "，实际 " + y for x, y in observed_delta[key]
                    )[:240]
                if key in causes:
                    tests[-1].update(
                        raw_status="failed", status="error", detail=causes[key]
                    )
    children = {}
    for key in closed:
        pkg, name, _ = key
        if key in started:
            if key in active_parent:
                children.setdefault(active_parent[key], []).append(closed[key])
            continue
        # Some report producers only emit terminal events. Without a
        # matching run, a later terminal prefix is the only usable evidence.
        parent = name
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if (pkg, parent, 1) in closed and int(closed[pkg, parent, 1]["id"][3:]) > int(
                closed[key]["id"][3:]
            ):
                children.setdefault((pkg, parent, 1), []).append(closed[key])
                break
    parents = []
    index = {t["id"]: i for i, t in enumerate(tests)}
    for key, nested in children.items():
        # A child may have finished before its parent was interrupted.
        if key not in closed:
            continue
        t = closed[key]
        raw_status = t.get("raw_status", t["status"])
        bad = any(row.get("raw_status", row["status"]) == "failed" for row in nested)
        if any(index[child["id"]] >= index[t["id"]] for child in nested) or (
            bad and raw_status != "failed"
        ):
            valid = False
            continue
        if raw_status == "passed" or (
            raw_status == "failed" and bad and key not in diagnostic
        ):
            parents.append(dict(**t, children=[item["id"] for item in nested]))
    omitted = {row["id"] for row in parents}
    tests = [row for row in tests if row["id"] not in omitted]
    failed_packages = {key for key, state in packages.items() if state == "fail"}
    skipped_packages = {key for key, state in packages.items() if state == "skip"}
    # A package ending with "skip" normally contains no runnable tests.
    # A passing/failed test in that package contradicts its terminal event.
    if not package_failures <= failed_packages or any(
        pkg in skipped_packages and entry["status"] != "skipped"
        for (pkg, _, _), entry in closed.items()
    ):
        valid = False
    stream_valid = valid
    valid = valid and not opened and observed == set(packages)
    package_errors = [
        dict(
            suite=public_names[pkg],
            status="error",
            raw_status="failed",
            detail=causes.get((pkg, None, 1), "包级执行失败，缺少对应的失败用例"),
            output_sha256=fingerprints[pkg, None, 1].hexdigest()
            if (pkg, None, 1) in fingerprints
            else None,
        )
        for pkg, terminal in packages.items()
        if terminal == "fail" and pkg not in package_failures
    ]
    failed = sum(t["status"] == "failed" for t in tests)
    complete = bool(
        tests
        and packages
        and valid
        and type(code) is int and code == int(bool(failed))
        and {k for k, v in packages.items() if v == "fail"} == package_failures
        and not any(t["status"] in {"skipped", "error"} for t in tests)
    )
    report = dict(
        format="go-test-json",
        event_count=len(closed),
        events_consistent=valid,
        package_errors=package_errors,
        parents=parents,
        tests=tests,
        packages={public_names[k]: v for k, v in packages.items()},
        complete=complete,
        metrics={"tests.failed": failed},
        exit_code=code,
        command=command,
        image=image,
        output_sha256=output_hash.hexdigest(),
    )
    from .go_accounting import receipt
    from .runtime_observation import compare

    starts = []
    for key, number in started.items():
        if key in closed:
            starts.append([number, closed[key]["id"]])
        else:
            pkg, name, _ = key
            starts.append([number, dict(
                suite=public_names[pkg], name=redact(name)[:220],
                identity_sha256=hashlib.sha256(json.dumps([pkg, name]).encode()).hexdigest(),
                output_sha256=fingerprints[key].hexdigest() if key in fingerprints else None,
            )])
    return receipt(
        report, started=starts, observed=public_names.values(), valid=stream_valid,
        resources=resources if resources is not None else compare(None, None),
        timeout=timeout,
    )


def jest_report(raw, *, include_failures=False):
    from .formats import base, test

    data = json.loads(raw)
    out = base("jest")
    mapping = {
        "passed": "passed",
        "failed": "failed",
        "pending": "skipped",
        "todo": "skipped",
        "disabled": "skipped",
    }
    suites = data["testResults"]
    require(
        isinstance(suites, list)
        and len(suites) == data.get("numTotalTestSuites", len(suites)),
        "Jest 套件清单不完整",
    )
    issues = []
    for idx, suite in enumerate(suites):
        rows = suite["assertionResults"]
        require(isinstance(rows, list), "Jest 断言清单无效")
        if not rows or (
            suite.get("status") == "failed"
            and not any(t["status"] == "failed" for t in rows)
        ):
            # A setup error is not a failed assertion. Keep all other suites,
            # without leaking captured stdout, file names or stack traces.
            msg = str(suite.get("message") or "")
            category = "unclassified"
            for pat, label in [
                (
                    r"Cannot find module|MODULE_NOT_FOUND|Could not locate module",
                    "module_resolution",
                ),
                (
                    r"SyntaxError|unexpected token|Cannot use import statement",
                    "transform",
                ),
                (r"TypeError|ReferenceError", "initialization"),
                (r"ECONNREFUSED|ENOTFOUND", "service"),
                (r"ENOMEM|ENOSPC|EAGAIN", "resource"),
            ]:
                if re.search(pat, msg, re.I):
                    category = label
                    break
            issues.append(
                dict(
                    index=idx,
                    source_sha256=hashlib.sha256(
                        str(suite.get("name", "")).encode()
                    ).hexdigest(),
                    message_sha256=hashlib.sha256(msg.encode()).hexdigest(),
                    reason=category,
                )
            )
        for row in suite["assertionResults"]:
            require(row["status"] in mapping, "未知 Jest 状态")
            out["tests"].append(
                test(
                    row["fullName"],
                    mapping[row["status"]],
                    row.get("duration"),
                    suite=suite["name"],
                    detail="\n".join(x for x in row["failureMessages"] if isinstance(x,str))
                    if include_failures and row["status"]=="failed" and isinstance(row.get("failureMessages"),list)
                    else "",
                )
            )
    require(
        len(out["tests"]) == data["numTotalTests"]
        and all(
            sum(t["status"] == state for t in out["tests"]) == data[key]
            for state, key in [
                ("passed", "numPassedTests"),
                ("failed", "numFailedTests"),
            ]
        )
        and all(
            type(data[k]) is int and data[k] >= 0
            for k in ("numTotalTests", "numPassedTests", "numFailedTests")
        ),
        "Jest 逐项与汇总不符",
    )
    runtime = data.get("numRuntimeErrorTestSuites", 0)
    require(type(runtime) is int and 0 <= runtime <= len(suites), "Jest 套件异常数无效")
    out["jest_suites"] = dict(
        total=len(suites),
        issues=issues,
        runtime=runtime,
        success=data.get("success") is True,
        assertions=len(out["tests"]),
    )
    out["complete"] = bool(
        suites
        and out["tests"]
        and not runtime
        and not issues
        and data.get("success") is (data["numFailedTests"] == 0)
    )
    return out


def checked_junit(raw, events, summary, exit_code):
    counts = json.loads(events or b"{}")
    if not counts:
        return junit(raw)
    require(
        isinstance(counts, dict)
        and set(counts) == {"passed"}
        and type(counts["passed"]) is int
        and counts["passed"] > 0
        and exit_code in (0, 1),
        "存在未通过的子测试或不完整的子测试事件",
    )
    root = xml_data(raw)
    suites = list(root.iter("testsuite"))
    require(
        len(suites) == 1 and suites[0].get("name") == "pytest",
        "子测试需要单个 pytest 测试套件",
    )
    suite = suites[0]
    rows = len(suite.findall("testcase"))
    expected = rows + counts["passed"]
    failures = len(suite.findall("testcase/failure"))
    errors = len(suite.findall("testcase/error"))
    skipped = len(suite.findall("testcase/skipped"))
    passed = rows - failures - errors - skipped
    line = summary.decode(errors="replace").strip().splitlines()[-1:] or [""]
    # pytest may omit successful subtests under -q. They must still be
    # independently present in both the event stream and the XML total.
    xfailed = len(suite.findall("testcase/skipped[@type='pytest.xfail']"))
    pairs = re.findall(
        r"\b(\d+) (failed|errors?|skipped|passed|xfailed|xpassed|subtests? passed)\b", line[0]
    )
    counters = {k.replace("subtests ", "subtest ").rstrip("s"): int(n) for n,k in pairs}
    quiet_subtests = "subtest passed" not in counters
    require(len(counters)==len(pairs) and counters, "pytest 汇总为空或存在重复计数")
    require(
        int(suite.attrib["tests"]) == expected
        and exit_code == int(bool(failures or errors))
        and counters.get("failed", 0) == failures
        and counters.get("error", 0) == errors
        and counters.get("skipped", 0) + xfailed == skipped
        and counters.get("xfailed", 0) == xfailed
        and counters.get("passed", 0) + counters.get("xpassed",0) == passed
        and (not quiet_subtests or re.search(r"\bin [0-9.]+s\b",line[0]))
        and counters.get("subtest passed", counts["passed"]) == counts["passed"],
        "pytest 主测试、子测试事件与汇总不一致",
    )
    out = junit(raw, passed_subtests=counts["passed"])
    out.update(
        subtests=counts,
        pytest_counters=counters,
        subtest_events_sha256=hashlib.sha256(events).hexdigest(),
        junit_total=expected,
    )
    return out
