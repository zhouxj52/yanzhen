"""Recover Python declarations from a frozen tree without importing the application."""

from __future__ import annotations

import ast
import base64
import configparser
import fnmatch
import hashlib
import json
import re
import shlex
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from .formats import require
from .python_layout import FIXTURE_PROVIDERS, Requirements

TEST_GROUPS = {"test", "tests", "testing", "ci", "dev", "development"}
# Only fixture providers are eligible. The installed distribution must also
# advertise a pytest11 entry point. No autoload, retry or result plugins.
PROVIDERS = set(FIXTURE_PROVIDERS) | {
    "pytest-codspeed",
    "pytest-html",
    "pytest-metadata",
    "pytest-localserver",
    "pytest-redis",
    "pytest-snapshot",
    "pytest-flask",
    "pytest-postgresql",
    "pytest-aiohttp",
    "pytest-httpserver",
    "pytest-socket",
}
IDENT = r"[A-Za-z_]\w*"
MODULE = re.compile(IDENT + r"(?:\." + IDENT + r")*", re.ASCII)
SUPPORTED = ("3.12", "3.13", "3.14", "3.15", "3.11", "3.10", "3.9")


def metadata(root):
    path = root / "pyproject.toml"
    require(not path.is_symlink(), "项目声明不能是链接")
    return tomllib.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}


def local_file(root, rel):
    path = root / rel
    return (
        path.is_file()
        and path.resolve().is_relative_to(root.resolve())
        and not any((root / p).is_symlink() for p in (rel, *Path(rel).parents))
    )


def local_module(root, module):
    if not MODULE.fullmatch(module):
        return None
    parts = module.split(".")
    found = []
    for base in (Path("."), Path("src")):
        folder = base.joinpath(*parts)
        for rel in (folder.with_suffix(".py"), folder / "__init__.py"):
            if local_file(root, rel):
                found.append(root / rel)
    return found[0] if len(found) == 1 else None


def _group(table, name, parents=()):
    """PEP 735 includes refer to groups, not other files or shell fragments."""
    require(
        name in table and name not in parents and isinstance(table[name], list),
        "测试依赖组缺失或存在循环引用",
    )
    for item in table[name]:
        if isinstance(item, str):
            yield item
        else:
            require(
                isinstance(item, dict)
                and set(item) == {"include-group"}
                and isinstance(item["include-group"], str),
                "依赖组包含未支持的声明",
            )
            yield from _group(
                table, canonicalize_name(item["include-group"]), (*parents, name)
            )


def _groups(groups):
    table = {
        canonicalize_name(name, validate=True): rows for name, rows in groups.items()
    }
    require(len(groups) == len(table), "存在名称相同的依赖组")
    for key in table:
        if key in TEST_GROUPS:
            yield from _group(table, key)


def _declared(lines):
    require(isinstance(lines, list), "Python 依赖必须是列表")
    for item in lines:
        require(
            isinstance(item, str)
            and len(item.splitlines()) == 1
            and not any(c in item for c in "\n\r$\\\x00"),
            "依赖中存在动态表达式或选项",
        )
        try:
            req = Requirement(item)
        except ValueError:
            raise ValueError("依赖不是可核对的 Python 发行包声明") from None
        require(not req.url, "不允许直接 URL、本地或动态依赖")
        yield str(req)


def _dynamic(spec, runtime):
    project = spec.get("project", {})
    dynamic = set(project.get("dynamic", []))
    fields = dynamic & (
        {"dependencies"} if runtime else {"dependencies", "optional-dependencies"}
    )
    if not fields:
        return []
    require(not fields.intersection(project), "同一依赖字段不能同时为静态和动态")
    backend = spec.get("build-system", {}).get("build-backend")
    tool = spec.get("tool", {})
    files = []
    if backend == "hatchling.build":
        hooks = tool.get("hatch", {}).get("metadata", {}).get("hooks", {})
        hook = hooks.get("requirements_txt") or hooks.get("requirements-txt")
        require(
            hook
            and not (hooks.get("requirements_txt") and hooks.get("requirements-txt"))
            and any(
                canonicalize_name(Requirement(v).name) == "hatch-requirements-txt"
                for v in spec["build-system"].get("requires", [])
            ),
            "Hatch 动态依赖缺少明确的 requirements 文件或构建插件",
        )
        if "dependencies" in fields:
            files.append(hook.get("files"))
        if "optional-dependencies" in fields:
            groups = hook.get("optional-dependencies")
            require(isinstance(groups, dict), "未找到 Hatch 可选依赖声明")
            files.extend(
                paths for name, paths in groups.items() if name.lower() in TEST_GROUPS
            )
    elif backend == "setuptools.build_meta":
        hook = tool.get("setuptools", {}).get("dynamic", {})
        if "dependencies" in fields:
            files.append(hook.get("dependencies", {}).get("file"))
        if "optional-dependencies" in fields:
            groups = hook.get("optional-dependencies")
            require(isinstance(groups, dict), "未找到 setuptools 可选依赖声明")
            files.extend(
                v.get("file") for key, v in groups.items() if key.lower() in TEST_GROUPS
            )
    else:
        raise ValueError("未找到可独立核对的动态依赖文件，不能执行仓库构建脚本推断依赖")
    result = []
    for paths in files:
        if isinstance(paths, str):
            paths = [paths]
        require(isinstance(paths, list) and paths, "动态依赖未指定有效文件")
        for path in paths:
            require(
                isinstance(path, str)
                and re.fullmatch(r"[\w./-]+", path)
                and not Path(path).is_absolute()
                and ".." not in Path(path).parts,
                "动态依赖路径必须位于项目内",
            )
            result.append(path)
    return result


def _include(root, lock, paths):
    for path in paths:
        require(local_file(root, Path(path)), "声明的依赖文件缺失或不属于当前项目")
        try:
            lock.include(root, root / path)
        except (ValueError, RecursionError, OSError):
            raise ValueError("依赖文件含未支持的引用、选项或来源") from None
    # A hash-bearing file may not be silently converted to unhashed requirements.
    require(
        not lock.hashes,
        "依赖附带发行包摘要，需要完整的哈希安装流程，不能改用未校验清单",
    )


def _candidates(spec, minor):
    # A finite set of PEP 440 comparisons on stable versions changes truth at
    # release boundaries only. Test each boundary and its two neighbours.
    patches = {0, 1}
    for item in spec:
        match = re.match(r"^" + re.escape(minor) + r"\.(\d+)", item.version)
        if match:
            n = int(match[1])
            patches.update({max(0, n - 1), n, n + 1})
    return [f"{minor}.{n}" for n in sorted(patches) if spec.contains(f"{minor}.{n}")]


def _docker_python(dockerfile):
    """Only infer from a unique literal official Python version, never a build arg."""
    versions = set(
        re.findall(
            r"(?aim)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(?:docker\.io/library/)?"
            r"python:(3\.\d+)(\.\d+)?(?:-[\w.-]+)?(?:[ \t]+AS[ \t]+[\w.-]+)?[ \t]*\r?$",
            dockerfile,
        )
    )
    return next(iter(versions)) if len(versions) == 1 else None


def interpreter(requires, dockerfile=""):
    """Choose a compatible series, then check the actual patch in the image."""
    require(isinstance(requires, str), "requires-python 必须是版本范围")
    spec = SpecifierSet(requires)
    if declared := _docker_python(dockerfile):
        minor, patch = declared
        require(
            requires or minor in SUPPORTED,
            "Dockerfile 声明的 Python 版本 " + minor + patch + " 不在可用镜像范围内",
        )
        if minor in SUPPORTED and (
            (patch and spec.contains(minor + patch))
            or (not patch and _candidates(spec, minor))
        ):
            if patch:
                return minor + patch
            if not any(
                item.operator == "==" and "*" not in item.version for item in spec
            ):
                return minor
    for minor in SUPPORTED:
        versions = _candidates(spec, minor)
        if versions:
            # An exact release is a version pin. A series with a lower bound
            # must not accidentally resolve to that boundary's first patch.
            exact = any(
                item.operator == "==" and "*" not in item.version for item in spec
            )
            return versions[0] if exact else minor
    raise ValueError("所需 Python 版本 " + str(spec) + " 不在可用镜像范围内")


def guard(recipe, requires):
    if not requires:
        return recipe
    require("WORKDIR /deps\n" in recipe, "缺少 Python 版本检查位置")
    data = base64.b64encode(requires.encode()).decode()
    # The marker is part of the platform recipe. Only the base64 payload comes
    # from the checkout; it is parsed as a specifier, never as executable text.
    stmt = (
        "import base64, platform, sys; from pip._vendor.packaging.specifiers import SpecifierSet; "
        f"s=SpecifierSet(base64.b64decode('{data}').decode()); v=platform.python_version(); "
        "sys.exit(0 if s.contains(v) else 'PY_RUNTIME_MISMATCH '+v)"
    )
    return recipe.replace(
        "WORKDIR /deps\n",
        "RUN --network=none python -I -c " + json.dumps(stmt) + "\nWORKDIR /deps\n",
        1,
    )


@dataclass(frozen=True)
class Package:
    manifest: bytes
    sources: dict
    requires: str
    version: str
    runtime: bool
    dynamic: bool
    build: bool = False
    declared_image: bool = False

    @property
    def profile(self):
        if self.build:
            return "build"
        return "runtime" if self.runtime else "full"

    @property
    def key(self):
        return (
            self.manifest
            + b"\0python-hash-verified-wheel-v1\0"
            + json.dumps([self.profile, self.requires, self.version]).encode()
        )

    def receipt(self):
        return {
            "stack": "py",
            "source": "resolution",
            "profile": self.profile,
            "sources": self.sources,
            "python": self.version,
            "requires_python": self.requires,
            "manifest_sha256": hashlib.sha256(self.manifest).hexdigest(),
            "distributions": len(
                {
                    canonicalize_name(Requirement(line).name)
                    for line in self.manifest.decode().splitlines()
                }
            ),
        }


def resolve(root, *, runtime=False, build=False, pins=None):
    """Keep runtime and testing independent; never discard a required runtime pin."""
    from .restoration import poetry

    spec = metadata(root)
    project = spec.get("project", {})
    version_range = project.get("requires-python", "")
    require(
        isinstance(version_range, str)
        and re.fullmatch(r"[\d<>=.,!~* a-zA-Z+-]*", version_range)
        and "===" not in version_range,
        "requires-python 必须是可核对的版本范围",
    )
    try:
        requires = str(SpecifierSet(version_range))
    except ValueError:
        raise ValueError("requires-python 必须是可核对的版本范围") from None
    dockerfile = root / "Dockerfile"
    docker_text = (
        dockerfile.read_text(errors="replace")
        if local_file(root, Path("Dockerfile"))
        else ""
    )
    version = interpreter(requires, docker_text)
    declared_image = _docker_python(docker_text) is not None
    lock = Requirements()
    for file in ("pyproject.toml", "poetry.lock", "Dockerfile"):
        if local_file(root, Path(file)):
            lock.sources[file] = hashlib.sha256((root / file).read_bytes()).hexdigest()
        else:
            require(not (root / file).is_symlink(), "项目声明不能通过链接读取")
    if build:
        require(not runtime, "构建环境和运行环境不能混用")
        backend = spec.get("build-system", {})
        requires_build = list(_declared(backend.get("requires", [])))
        require(
            requires_build
            and isinstance(backend.get("build-backend"), str)
            and backend["build-backend"]
            and not backend.get("backend-path"),
            "缺少可独立还原的 Python 构建系统",
        )
        return Package(
            ("\n".join(dict.fromkeys(requires_build)) + "\n").encode(),
            lock.sources,
            requires,
            version,
            False,
            bool(project.get("dynamic")),
            build=True,
            declared_image=declared_image,
        )
    locked = poetry(root)
    if locked:
        lines = list(_declared(locked))
    else:
        files = _dynamic(spec, runtime)
        # For projects without PEP 621 runtime fields the conventional
        # requirements file also applies when build-system.requires is present.
        if "dependencies" not in project and "dependencies" not in project.get(
            "dynamic", []
        ):
            files.extend(
                ["requirements.txt"] if (root / "requirements.txt").is_file() else []
            )
        _include(root, lock, files)
        requirements = project.get("dependencies", [])
        if pins is not None:
            from .harness_env import pinned
            require(isinstance(requirements, list), "项目依赖声明无效")
            index = []
            for item in requirements:
                if Requirement(item).url:
                    pins.append(pinned(item))
                else:
                    index.append(item)
            requirements = index
        lines = list(_declared(requirements)) + lock.lines
        if not runtime:
            lines += list(
                _declared(list(_groups(project.get("optional-dependencies", {}))))
            )
            lines += list(_declared(list(_groups(spec.get("dependency-groups", {})))))
        lines += list(_declared(spec.get("build-system", {}).get("requires", [])))
    # A declared empty PEP 621 list is different from missing metadata.
    empty_runtime = (
        project.get("dependencies") == []
        and "dependencies" not in project.get("dynamic", [])
        and not spec.get("tool", {}).get("poetry")
    )
    require(lines or pins or empty_runtime, "没有静态 Python 依赖声明")
    if not runtime:
        names = {canonicalize_name(Requirement(v).name) for v in lines}
        if "pytest" not in names:
            lines.append("pytest")
        if "pytest-asyncio" not in names and async_tests(root):
            lines.append("pytest-asyncio")
    return Package(
        ("\n".join(dict.fromkeys(lines)) + ("\n" if lines else "")).encode(),
        lock.sources,
        requires,
        version,
        runtime,
        bool(project.get("dynamic")),
        declared_image=declared_image,
    )


PYTEST_CONFIGS = (
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
)


def _patterns(files):
    """Recognise projects with custom file patterns, without expanding paths."""
    for name in PYTEST_CONFIGS:
        if name not in files:
            continue
        try:
            if name.endswith(".toml"):
                spec = tomllib.loads(files[name].decode("utf-8-sig"))
                cfg = (
                    spec.get("tool", {}).get("pytest")
                    if name == "pyproject.toml"
                    else spec.get("pytest", {})
                )
                if cfg is None:
                    continue
                opts = cfg.get("ini_options", cfg)
            else:
                parser = configparser.RawConfigParser()
                parser.read_string(files[name].decode("utf-8-sig"))
                opts = parser["tool:pytest" if name == "setup.cfg" else "pytest"]
            patterns = opts.get("python_files", [])
            if isinstance(patterns, str):
                patterns = shlex.split(patterns)
            if not isinstance(patterns, list) or not all(
                isinstance(v, str) and re.fullmatch(r"[\w.*?-]+\.py", v)
                for v in patterns
            ):
                return []
            return patterns
        except (UnicodeError, ValueError, KeyError, AttributeError, configparser.Error):
            return []
    return []


def pytest_files(files):
    patterns = _patterns(files)
    return bool(patterns) and any(
        fnmatch.fnmatchcase(Path(name).name, pattern)
        for name in files
        for pattern in patterns
    )


def _uses_async_plugin(data):
    if b"asyncio" not in data:
        return False
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        return False
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.ImportFrom)
            and not node.level
            and (node.module or "").partition(".")[0] == "pytest_asyncio"
        ):
            return True
        if isinstance(node, ast.Import) and any(
            v.name.partition(".")[0] == "pytest_asyncio" for v in node.names
        ):
            return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "asyncio"
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "mark"
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "pytest"
        ):
            return True
    return False


def async_tests(root):
    """Intake and installation must agree even with custom pytest filenames."""
    if isinstance(root, dict):
        config = root
        inputs = (
            (Path(name).name, lambda content=value: content)
            for name, value in root.items()
            if name.endswith(".py")
        )
    else:
        config = {
            name: (root / name).read_bytes()
            for name in PYTEST_CONFIGS
            if local_file(root, Path(name))
        }
        inputs = (
            (path.name, path.read_bytes)
            for path in root.rglob("*.py")
            if local_file(root, path.relative_to(root))
        )
    patterns = _patterns(config) or ["test_*.py", "*_test.py"]
    return any(
        _uses_async_plugin(read())
        for name, read in inputs
        if name == "conftest.py"
        or any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)
    )


def requested_plugins(root, manifest):
    """Allow only explicit local aliases bound to checked-in modules and fixture providers."""
    spec = metadata(root)
    mapping = spec.get("project", {}).get("entry-points", {}).get("pytest11", {})
    # Autoload is disabled in the isolated worker. Normal pytest installs
    # still activate the project's own entry points without a conftest.
    require(isinstance(mapping, dict), "pytest11 声明格式不正确")
    aliases = {}
    for name, module in mapping.items():
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z_]\w*(?:[.-]\w+)*", name, re.ASCII)
                and name != "yz_subtests" and isinstance(module, str)
                and module != "yz_subtests" and local_module(root, module),
                "pytest11 插件入口缺少可核对的项目内模块")
        aliases[name] = module
    conf = root / "conftest.py"
    if mapping and local_file(root, Path("conftest.py")):
        try:
            tree = ast.parse(conf.read_bytes())
            declarations = [
                node
                for node in tree.body
                if isinstance(node, ast.Assign)
                and any(
                    isinstance(t, ast.Name) and t.id == "pytest_plugins"
                    for t in node.targets
                )
            ]
            require(
                len(declarations) <= 1
                and all(len(node.targets) == 1 for node in declarations),
                "pytest 插件声明不唯一",
            )
            for node in declarations:
                value = ast.literal_eval(node.value)
                items = [value] if isinstance(value, str) else value
                require(
                    isinstance(items, (tuple, list))
                    and all(isinstance(alias, str) for alias in items),
                    "pytest_plugins 必须是模块名或模块名列表",
                )
        except (SyntaxError, RecursionError, ValueError):
            raise ValueError("无法核对 pytest 插件声明或本地 pytest11 入口") from None
    permitted = PROVIDERS
    # Runtime frameworks also depend on AnyIO. Its pytest entry point
    # should be loaded only for suites actually declaring its configuration.
    pytest_config = spec.get("tool", {}).get("pytest", {})
    if isinstance(pytest_config,dict) and any(
        isinstance(table,dict) and "anyio_mode" in table
        for table in (pytest_config,pytest_config.get("ini_options"))
    ):
        permitted = PROVIDERS | {"anyio"}
    providers = sorted(
        {
            canonicalize_name(Requirement(line).name)
            for line in manifest.decode().splitlines()
        }
        & permitted
    )
    required = sorted(
        {
            canonicalize_name(req.name)
            for line in manifest.decode().splitlines()
            if not (req := Requirement(line)).marker
        }
        & permitted
    )
    # pytest-html calls the hooks supplied by the metadata plugin. Autoload stays off.
    if "pytest-html" in providers and "pytest-metadata" not in providers:
        providers=sorted([*providers,"pytest-metadata"])
    if "pytest-html" in required and "pytest-metadata" not in required:
        required=sorted([*required,"pytest-metadata"])
    return {"local": aliases, "providers": providers, "required": required}


# Executed only in the isolated test worker. Query distribution metadata rather
# than importing a package guessed from the spelling of its distribution name.
PLUGIN_QUERY = """import importlib.metadata as md, json, re, sys
from _pytest.config import builtin_plugins
requested=json.loads(sys.argv[1])
providers=set(requested['providers'])
found={}
local={}
if set(builtin_plugins) & set(requested['local']):
    sys.exit(2)
for dist in md.distributions():
    name=re.sub('[-_.]+', '-', dist.name or '').lower()
    if name in providers:
        if name in found:
            sys.exit(3)
        found[name]=[ep.value for ep in dist.entry_points if ep.group=='pytest11']
    if any(ep.group=='pytest11' and ep.name in requested['local'] for ep in dist.entry_points):
        sys.exit(4)
for dist in md.distributions(path=['/tmp/installed']):
    for ep in dist.entry_points:
        if ep.group=='pytest11' and ep.name in requested['local']:
            local.setdefault(ep.name,[]).append(ep.value)
print(json.dumps([found,local],sort_keys=True))
"""


def bind_plugins(requested, options, result):
    try:
        found, actual = json.loads(result)
        require(
            actual == {key: [module] for key, module in requested["local"].items()},
            "项目安装后的 pytest11 入口与源码声明不一致",
        )
        require(
            isinstance(found, dict) and set(found) <= set(requested["providers"]),
            "出现未请求的插件发行包",
        )
        modules = []
        for name in requested["providers"]:
            values = found.get(name, [])
            require(
                isinstance(values, list)
                and (values or name not in requested["required"]),
                "缺少声明的 pytest11 夹具插件 " + name,
            )
            for module in values:
                require(
                    isinstance(module, str)
                    and MODULE.fullmatch(module)
                    and module not in {"yz_subtests", *requested["local"]}
                    and module not in modules,
                    "pytest 插件模块声明无效",
                )
                modules.append(module)
    except (TypeError, AttributeError, json.JSONDecodeError):
        raise ValueError("无法核对已安装的 pytest 插件元数据") from None
    selected = list(options)
    for plugin in dict.fromkeys([*sorted(requested["local"]), *modules]):
        if plugin not in selected:
            selected.extend(["-p", plugin])
    return selected


def missing_junit(tail, code):
    """Logs are untrusted. Retain an evidence fingerprint and categories, never free text."""
    reason = "未取得完整 JUnit，退出码 " + str(code)
    if not tail:
        return reason
    classes = (
        (
            rb"ModuleNotFoundError: No module named|ImportError: No module named",
            "模块未找到",
        ),
        (
            rb"Error importing plugin|PluginValidationError|Plugin already registered",
            "插件加载异常",
        ),
        (
            rb"while parsing the following warning configuration|invalid -W option",
            "警告过滤配置无法解析",
        ),
        (
            rb"unrecognized arguments|unrecognized option|UsageError:",
            "测试参数无法解析",
        ),
        (rb"ImportError while loading conftest", "测试配置导入异常"),
        (rb"No such file or directory|FileNotFoundError:", "文件或可执行程序缺失"),
        (rb"ConnectionRefusedError|could not connect to server", "服务连接被拒绝"),
    )
    hints = [
        label for pattern, label in classes if re.search(pattern, tail, re.IGNORECASE)
    ]
    return (
        reason
        + ("。日志信号 " + "、".join(hints) if hints else "")
        + "。日志末段 SHA-256 "
        + hashlib.sha256(tail).hexdigest()
    )


PREPARATION_ERRORS = (
    ValueError,
    OSError,
    subprocess.TimeoutExpired,
    RecursionError,
    TypeError,
    AttributeError,
    KeyError,
)


def prepare(sandbox, path, full, runtime, *, build=None):
    """Only a full image can be used for tests. The wheel can survive a service failure."""
    runners = sandbox.project["runners"]
    package_root = sandbox.root / "pyproject.toml"
    bind = path == sandbox.root or not package_root.is_file()
    if bind:
        for name in ("pytest", "wheel"):
            if name in runners:
                runners[name] = None
    try:
        image = full()
    except PREPARATION_ERRORS as exc:
        detail = str(exc) if type(exc) is ValueError else type(exc).__name__
        sandbox.issues.append("完整 Python 依赖未就绪，尝试运行环境 " + detail[:100])
        try:
            image = runtime()
        except PREPARATION_ERRORS:
            if (
                build
                and path == sandbox.root
                and "wheel" in runners
                and package_root.is_file()
            ):
                # The HTTP server must still see the *runtime* failure. A build
                # image is visible exclusively to the isolated wheel task.
                try:
                    runners["wheel"] = build()
                except PREPARATION_ERRORS as err:
                    detail = str(err) if type(err) is ValueError else type(err).__name__
                    sandbox.issues.append("Python 构建依赖未就绪 " + detail[:100])
            raise
        if bind and "wheel" in runners:
            runners["wheel"] = image
        return image
    if bind:
        for name in ("pytest", "wheel"):
            if name in runners:
                runners[name] = image
    return image


def legacy_compatible(files):
    spec = tomllib.loads(files.get("pyproject.toml", b"").decode("utf-8-sig"))
    project = spec.get("project", {})
    return not (
        project.get("requires-python")
        or project.get("dynamic")
        or spec.get("dependency-groups")
        or any(
            name in files for name in ("requirements.txt", "poetry.lock", "Dockerfile")
        )
    )


def detect_plugins(source):
    if not any(
        (source / name).is_file() for name in ("pyproject.toml", "requirements.txt")
    ):
        return None
    try:
        package = resolve(source, pins=[])
    except ValueError:
        # Custom images can support projects with no static dependency list.
        # Never let unknown dependencies suppress a declared local entry point.
        if metadata(source).get("project", {}).get("entry-points", {}).get("pytest11"):
            raise
        return None
    result = requested_plugins(source, package.manifest)
    return result if any(result.values()) else None


def capture_plugins(project):
    """A malformed test-only declaration must not block application intake."""
    from ..verifyagent.projects import folder

    try:
        plugins = detect_plugins(folder(project["id"]) / "source")
    except PREPARATION_ERRORS:
        project["pytest_plugins_unresolved"] = True
    else:
        if plugins:
            project["pytest_plugins"] = plugins


def bound_plugins(project, source):
    require(
        not project.get("pytest_plugins_unresolved"), "未能核对 pytest 夹具插件声明"
    )
    current = detect_plugins(source)
    require(project.get("pytest_plugins") == current, "pytest 插件声明与接入快照不一致")
    return current


def pytest_options(docker, common, plugins, options, preparation):
    raw = docker(
        *common,
        "python",
        "-I",
        "-c",
        PLUGIN_QUERY,
        json.dumps(plugins),
        capture=True,
        check=False,
        timeout=30,
    )
    require(raw.returncode == 0, "无法读取隔离环境内的测试插件声明")
    from ..verifyagent.schema import digest

    selected = bind_plugins(plugins, options, raw.stdout)
    data = json.loads(raw.stdout)
    require(
        raw.stdout == (json.dumps(data, sort_keys=True) + "\n").encode(),
        "测试插件元数据回执格式异常",
    )
    preparation.append(
        {
            "command": ["pytest", "plugin-metadata"],
            "exit_code": 0,
            "record": {
                "sha256": hashlib.sha256(raw.stdout).hexdigest(),
                "metadata": data,
                "digest": digest(data),
                "plugins": plugins,
                "options": selected,
            },
        }
    )
    return selected
