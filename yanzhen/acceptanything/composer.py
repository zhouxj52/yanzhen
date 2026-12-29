"""Replay locked PHP dependencies. No project scripts, plugins, custom registries or source checkout."""

from __future__ import annotations

import concurrent.futures
import hashlib
import io
import os
import json
import re
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

import httpx

from ..settings import ROOT
from .formats import require


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "Composer 文件存在重复键")
    return data


def _locked_distribution(pkg, *, match_source=False):
    """Use Composer’s expanded cache key, but only fetch by locked commit."""
    dist = pkg.get("dist") or {}
    source = pkg.get("source") or {}
    url = dist.get("url", "")
    ref = dist.get("reference", "")
    checksum = dist.get("shasum")
    problem = "缺少可独立取回的 Composer 固定发行包"
    require(
        dist.get("type") == "zip"
        and isinstance(ref, str)
        and re.fullmatch("[0-9a-f]{40}", ref)
        and source.get("reference", ref) == ref
        and not pkg.get("dist-mirrors")
        and not pkg.get("transport-options")
        and re.fullmatch("[0-9a-f]{40}|", checksum or ""),
        problem,
    )
    github = re.fullmatch(
        r"https://api\.github\.com/repos/([A-Za-z0-9][\w.-]*)/([A-Za-z0-9_][\w.-]*)/zipball/([0-9a-f]{40})",
        url,
    )
    if github:
        require(github[3] == ref, problem)
        if match_source:
            repository = f"https://github.com/{github[1]}/{github[2]}"
            require(
                source.get("type") == "git"
                and source.get("reference") == ref
                and source.get("url") in (repository, repository + ".git"),
                problem,
            )
        target = f"https://codeload.github.com/{github[1]}/{github[2]}/legacy.zip/{ref}"
        return url, target, ref, checksum
    forge = re.fullmatch(
        r"https://codeberg\.org/api/v1/repos/([a-zA-Z0-9_][a-zA-Z0-9_.-]*/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)/archive/(%prettyVersion%|%reference%|[0-9a-f]{40})\.zip",
        url,
    )
    require(
        forge
        and forge[2] in ("%prettyVersion%", "%reference%", ref)
        and source.get("type") == "git"
        and source.get("reference") == ref
        and source.get("url")
        in (
            "https://codeberg.org/" + forge[1],
            "https://codeberg.org/" + forge[1] + ".git",
        ),
        problem,
    )
    target = f"https://codeberg.org/api/v1/repos/{forge[1]}/archive/{ref}.zip"
    if forge[2] == "%prettyVersion%":
        version = pkg.get("version")
        require(
            isinstance(version, str)
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*", version),
            problem,
        )
        key = url.replace("%prettyVersion%", version)
    else:
        key = target
    return key, target, ref, checksum


def _cooldown(policy):
    # Apply the original manifest in the network-disabled Composer image.
    # A cooldown duration does not add installers, transport or package sources.
    require(
        isinstance(policy, dict)
        and set(policy) == {"cooldown"}
        and isinstance(policy["cooldown"], dict)
        and set(policy["cooldown"]) == {"period"},
        "Composer 有未识别的安装策略",
    )
    period = policy["cooldown"]["period"]
    require(
        (type(period) is int and period > 0)
        or (
            isinstance(period, str)
            and re.fullmatch(
                r"[1-9][0-9]* (?:seconds?|minutes?|hours?|days?|weeks?)", period
            )
        ),
        "Composer 冷却期无效",
    )


def passive_plugin(pkg, framework, development, declared):
    """Fetch an immutable distribution without activating its installer.

    Optional plugins can be skipped by Composer. Development plugins requiring
    hooks never stand in for a successful application test or autoload check.
    """
    name = pkg.get("name","")
    src = pkg.get("source") or {}
    extra = pkg.get("extra") or {}
    if (not all(isinstance(v,dict) for v in (src,extra,declared,pkg.get("dist")))
            or not isinstance(name, str) or not isinstance(src.get("url"), str)):
        return False
    if src.get("type")!="git" or not isinstance(src.get("reference"),str):
        return False
    url = re.fullmatch(r"https://github\.com/([A-Za-z0-9][\w.-]*/[A-Za-z0-9_][\w.-]*)\.git",src.get("url",""))
    if not url or pkg.get("dist",{}).get("url")!="https://api.github.com/repos/"+url[1]+"/zipball/"+src["reference"]:
        return False
    if framework and name in ("symfony/runtime","symfony/flex") and name==url[1]:
        return True
    return bool(
        declared.get(name) is True
        and (extra.get("plugin-optional") is True or development)
        and not any(extra.get(key) for key in ("plugin-modifies-downloads","plugin-modifies-install-path"))
        and isinstance(extra.get("class"),str) and extra["class"].strip()
        and isinstance(pkg.get("require"),dict) and "composer-plugin-api" in pkg["require"]
    )


def _passive_component(pkg, *, dev):
    """Recognize namespaced bridge libraries and dev extensions, never installers."""
    kind = pkg.get("type", "")
    bridge = re.fullmatch(r"symfony-([a-z][a-z0-9]*(?:-[a-z0-9]+)*)-bridge", kind)
    if bridge:
        parent = "symfony/" + bridge[1]
    elif dev and kind == "rector-extension":
        parent = "rector/rector"
    else:
        return False
    requires = pkg.get("require")
    extra = pkg.get("extra", {})
    autoload = pkg.get("autoload")
    source, dist = pkg.get("source"), pkg.get("dist")
    if not all(isinstance(v, dict) for v in (requires, extra, autoload, source, dist)):
        return False
    if (
        not isinstance(requires.get(parent), str)
        or not requires[parent].strip()
        or "composer-plugin-api" in requires
        or any(key == "class" or key.startswith(("installer-", "plugin-")) for key in extra)
        or pkg.get("scripts")
        or pkg.get("bin")
        or not isinstance(autoload.get("psr-4"), dict)
        or not autoload["psr-4"]
        or set(autoload) - {"psr-4", "exclude-from-classmap"}
        or not isinstance(dist.get("url"), str)
    ):
        return False
    for paths in autoload["psr-4"].values():
        entries = paths if isinstance(paths, list) else [paths]
        if not entries or any(
            not isinstance(p, str)
            or p.startswith("/")
            or "\\" in p
            or ":" in p
            or not p.isprintable()
            or ".." in PurePosixPath(p).parts
            for p in entries
        ):
            return False
    return True


def inspect(root, *, framework=False, development=False):
    spec = json.loads((root / "composer.json").read_bytes(), object_pairs_hook=unique)
    lock = json.loads((root / "composer.lock").read_bytes(), object_pairs_hook=unique)
    require(
        isinstance(spec, dict)
        and isinstance(lock, dict)
        and re.fullmatch("[a-f0-9]{32}", str(lock.get("content-hash", "")))
        and isinstance(lock.get("packages"), list),
        "Composer 锁文件不完整",
    )
    cfg = spec.get("config", {})
    require(isinstance(cfg, dict), "Composer 配置必须是对象")
    changed = lock.get("packages-dev", []) if development else []
    require(isinstance(changed, list), "无效的开发依赖")
    distributions = lock["packages"] + changed
    for index, pkg in enumerate(distributions):
        require(isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
                and isinstance(pkg.get("type", "library"), str), "发行包声明无效")
        if pkg.get("type") == "composer-plugin":
            require(passive_plugin(pkg, framework, index >= len(lock["packages"]),
                                  cfg.get("allow-plugins", {})),
                    "Composer 声明的安装插件缺少可离线还原的依据")
    if "policy" in cfg:
        _cooldown(cfg["policy"])
    if "platform" in cfg or "platform-overrides" in lock:
        profile = cfg.get("platform")
        require(
            isinstance(profile, dict)
            and set(profile) == {"php"}
            and isinstance(profile.get("php"), str)
            and re.fullmatch(r"8\.[0-9](?:\.[0-9]{1,3})?", profile["php"])
            and profile == lock.get("platform-overrides"),
            "Composer PHP 平台版本与锁不符或含扩展模拟",
        )
    require(
        isinstance(cfg, dict)
        and set(cfg)
        <= {
            "vendor-dir",
            "platform",
            "allow-plugins",
            "platform-check",
            "optimize-autoloader",
            "sort-packages",
            "preferred-install",
            "process-timeout",
            "classmap-authoritative",
            "apcu-autoloader",
            "secure-http",
            "discard-changes",
            "audit",
            "policy",
            "bump-after-update",
        }
        and not spec.get("extra", {}).get("installer-paths"),
        "Composer 有额外安装路径、平台模拟或自定义来源",
    )
    vendor = cfg.get("vendor-dir", "vendor")
    require(
        isinstance(vendor, str)
        and re.fullmatch(r"[a-zA-Z][\w.-]*(?:/[a-zA-Z][\w.-]*)*", vendor)
        and not (root / vendor).exists()
        and not (root / vendor).is_symlink()
        and not any(
            (root / part).is_symlink() for part in PurePosixPath(vendor).parents
        ),
        "Composer 依赖目录冲突或路径无效",
    )
    # A project can refer to a VCS source. Only the immutable locked dist is used.
    repos = spec.get("repositories", [])
    if isinstance(repos, dict):
        repos = list(repos.values())
    if framework and isinstance(repos,list):
        # An empty, in-project archive directory does not supply a single distribution.
        filtered = []
        for repo in repos:
            if isinstance(repo,dict) and repo.get("type") == "artifact":
                folder = repo.get("url","")
                require(set(repo) == {"type","url"} and re.fullmatch(r"[a-zA-Z][A-Za-z0-9_/-]*",folder)
                        and (root/folder).resolve().is_relative_to(root.resolve())
                        and (not (root/folder).exists() or (root/folder).is_dir())
                        and not any(i.name != ".gitkeep" or not i.is_file() or i.is_symlink()
                                    for i in (root/folder).glob("*")), "存在本地 Composer 发行包")
            else:
                filtered.append(repo)
        repos = filtered
    require(
        isinstance(repos, list)
        and all(
            isinstance(r, dict)
            and r.get("type") in {"git", "vcs"}
            and re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/?", r.get("url", ""))
            for r in repos
        ),
        "不支持的 Composer 仓库类型",
    )
    packages = {}
    kinds = {"library","metapackage","composer-plugin","symfony-bridge"}
    if framework:
        kinds.update({"symfony-bundle", "package"})
    for index, p in enumerate(distributions):
        if framework and index == len(lock["packages"]):
            kinds.update({"application","phpstan-extension","project","phpcodesniffer-standard"})
        name = p["name"]
        require(
            re.fullmatch(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", name)
            and name not in packages
            and not p.get("target-dir"),
            "Composer 包名重复、无效或指定了安装目标",
        )
        kind = p.get("type", "library")
        component = kind not in kinds
        if component:
            dev = framework and index >= len(lock["packages"])
            require(
                _passive_component(p, dev=dev),
                "Composer 缺少按普通库离线还原的依据 " + name,
            )
        if p.get("type") == "metapackage":
            require(not p.get("dist") and not p.get("source"), "元包来源不明确")
            packages[name] = None
            continue
        packages[name] = _locked_distribution(p, match_source=component)
    # Check declarations before any download, including transitively required
    # extensions. Only Composer in the offline image decides compatibility.
    _extension_sources(spec, lock, development=development)
    php = str(spec.get("require", {}).get("php", ""))
    m = re.fullmatch(r"(?:[~^]|>=)?\s*8\.(\d)(?:\.\d+|\.\*)?", php)
    series = "8" + m[1] if m and not php.startswith(("^", ">=")) else "85"
    require(series in ("83", "84", "85"), "当前没有匹配的 PHP 运行时")
    if framework:
        versions, _ = _supported_series(spec, lock, development=development)
        if versions and series not in versions:
            series = versions[0]
    return vendor, series, packages


def validate_archive(data, ref, shasum=None):
    if shasum:
        require(
            hashlib.sha1(data, usedforsecurity=False).hexdigest() == shasum,
            "发行包与锁文件摘要不一致",
        )
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(z.comment == ref.encode(), "发行包版本与锁文件不符")
        paths = set()
        prefix = set()
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            require(
                not p.is_absolute()
                and p.parts
                and ".." not in p.parts
                and "\\" not in info.filename
                and p not in paths
                and stat.S_IFMT(info.external_attr >> 16)
                in {0, stat.S_IFREG, stat.S_IFDIR},
                "发行包中有链接、重复或越界路径",
            )
            paths.add(p)
            prefix.add(p.parts[0])
        require(len(prefix) == 1 and z.testzip() is None, "发行包目录或校验不一致")


def read_cache(folder, key, ref, shasum):
    """An immutable content address and the original commit must both agree."""
    index=folder/(key+".sha256")
    try:
        if not index.is_file() or index.is_symlink():return None
        fingerprint=index.read_text(encoding="ascii").strip()
        if not re.fullmatch("[0-9a-f]{64}",fingerprint):return None
        path=folder/(fingerprint+".zip")
        if path.is_symlink() or not path.is_file():return None
        raw=path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=fingerprint:return None
        validate_archive(raw,ref,shasum)
        return raw
    except (OSError,ValueError,zipfile.BadZipFile):
        return None


def store_cache(folder,key,data):
    fingerprint=hashlib.sha256(data).hexdigest()
    try:
        folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        for name,raw in [(fingerprint+".zip",data),(key+".sha256",fingerprint.encode("ascii"))]:
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as f:
                f.write(raw)
            try:os.replace(f.name,folder/name)
            finally:Path(f.name).unlink(missing_ok=True)
    except OSError:
        pass  # a read-only cache never invalidates a verified fresh fetch


def obtain_files(directory, packages):
    cache=ROOT/".cache"/"runner-packages"/"composer"
    def download(item):
        name, dist = item
        key, url, ref, shasum = dist
        token=hashlib.sha256(json.dumps([url,ref,shasum]).encode()).hexdigest()
        data=read_cache(cache,token,ref,shasum)
        cached=data is not None
        for attempt in range(0 if cached else 3):
            try:
                with httpx.Client(
                    timeout=45, trust_env=False, follow_redirects=False
                ) as client:
                    response = client.get(url)
                    response.raise_for_status()
                    data = response.content
                    break
            except httpx.HTTPError as e:
                if attempt == 2 or (
                    isinstance(e, httpx.HTTPStatusError)
                    and e.response.status_code < 500
                ):
                    raise ValueError(
                        "Composer 发行包未能取回 " + name + " " + type(e).__name__
                    ) from None
                time.sleep(0.35 * (attempt + 1))
        try:
            if not cached:
                validate_archive(data, ref, shasum)
                store_cache(cache,token,data)
        except zipfile.BadZipFile:
            raise ValueError("Composer 发行包损坏 " + name) from None
        # Composer file cache keys are URL hashes, not trust anchors.
        file = (
            directory
            / "files"
            / name
            / (hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest() + ".zip")
        )
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("xb") as out:
            out.write(data)
        return dict(
            name=name,
            commit=ref,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        return list(
            pool.map(download, [(k, v) for k, v in sorted(packages.items()) if v])
        )


def _supported_series(spec, lock, *, development=False):
    """Rank only unambiguous series constraints. Composer still verifies every requirement."""
    declarations = [spec, *lock["packages"]]
    if development:
        declarations.extend(
            [{"require": spec.get("require-dev", {})}, *lock.get("packages-dev", [])]
        )
    versions = ["85", "84", "83"]
    evidence = []
    for pkg in declarations:
        constraint = pkg.get("require", {}).get("php", "")
        if not isinstance(constraint, str) or any(ch in constraint for ch in "|,()"):
            continue
        strict = re.fullmatch(r"(?:8\.([0-9])(?:\.(?:[0-9]+|\*))?|~8\.([0-9])\.[0-9]+)", constraint)
        if strict:
            versions = [v for v in versions if v == "8" + (strict[1] or strict[2])]
            evidence.append(constraint)
        for sign, major, minor in re.findall(
            r"(?:^|\s)(<|>=)(\d)\.(\d)(?:\.0)?(?=\s|$)", constraint
        ):
            bound = major + minor
            versions = [v for v in versions if ((v < bound) if sign == "<" else (v >= bound))]
            evidence.append(sign + major + "." + minor)
    return versions, sorted(set(evidence))


def runtimes(root, *, only_if_incompatible=False):
    """Migration approval can include a better series when the default is ruled out."""
    spec = json.loads((root / "composer.json").read_bytes(), object_pairs_hook=unique)
    lock = json.loads((root / "composer.lock").read_bytes(), object_pairs_hook=unique)
    _, default, _ = inspect(root)
    versions, evidence = _supported_series(spec, lock)
    if only_if_incompatible and default in versions:
        return []
    return [
        {
            "kind": "composer_runtime",
            "series": v,
            "default": default,
            "bounds": evidence,
            "source": hashlib.sha256((root / "composer.lock").read_bytes()).hexdigest(),
        }
        for v in versions
        if v != default
    ]


# Extensions are selected from a fixed set of trusted OS package names.
# A manifest supplies a constraint, never a package manager argument.
NATIVE_EXTENSIONS = frozenset({
    "ldap","soap","sockets","calendar","ftp","gettext","gmp","imap","pcntl",
    "shmop","sysvmsg","sysvsem","sysvshm","tidy","xsl"
})


def _extension_sources(spec, lock, *, development):
    """Map only trusted OS suffixes to the manifests requiring them, by scope."""
    constraints = [("composer.json", spec.get("require", {}))]
    groups = ["packages"]
    if development:
        constraints.append(("composer.json", spec.get("require-dev", {})))
        groups.append("packages-dev")
    constraints.extend(
        ("composer.lock", pkg.get("require", {})) for group in groups for pkg in lock.get(group, [])
    )
    result = {}
    for path, requirements in constraints:
        require(isinstance(requirements, dict), "PHP 依赖声明格式无效")
        for name, version in requirements.items():
            if name == "php" or name.startswith("ext-"):
                require(isinstance(version, str) and version.strip(), "PHP 或扩展版本约束无效")
            if name.startswith("ext-") and name[4:] in NATIVE_EXTENSIONS:
                result.setdefault(name, set()).add(path)
    return {k: sorted(v) for k, v in sorted(result.items())}


def development_extensions(root):
    spec = json.loads((root / "composer.json").read_bytes(), object_pairs_hook=unique)
    lock = json.loads((root / "composer.lock").read_bytes(), object_pairs_hook=unique)
    return _extension_sources(spec, lock, development=True)


def replay(root, record, *, runtime=None, framework=False, development=False):
    from .runtime import diagnostic
    from .sandbox import local, obtain

    event = dict(
        stack="php",
        source="composer-lock",
        state="blocked",
        scripts=False,
        plugins=False,
        dev=development,
    )
    record.append(event)
    try:
        vendor, series, packages = inspect(root, framework=framework, development=development)
    except (KeyError, AttributeError, TypeError) as e:
        raise ValueError("Composer 声明结构无效") from e
    if runtime is not None:
        require(runtime in runtimes(root), "未核实的 PHP 版本")
        series = runtime["series"]
    inputs = {
        f: hashlib.sha256((root / f).read_bytes()).hexdigest()
        for f in ("composer.json", "composer.lock")
    }
    event.update(vendor=vendor, series=series, inputs=inputs, count=len(packages))
    event["runtime_check"]="check-platform-reqs --no-dev"
    lock = json.loads((root / "composer.lock").read_bytes())
    profile = lock.get("platform-overrides")
    inactive=sorted(item["name"] for item in lock["packages"]+(lock.get("packages-dev",[]) if development else [])
                    if item.get("type")=="composer-plugin")
    if inactive:
        event.update(inactive_plugins=inactive, plugin_behavior="unverified")
    if profile:
        # Resolution metadata is not evidence of actual platform compatibility.
        # The offline image still has to pass check-platform-reqs --no-dev.
        event.update(
            locked_php=profile["php"], runtime_check="check-platform-reqs --no-dev"
        )
    declaration = json.loads((root / "composer.json").read_bytes(), object_pairs_hook=unique)
    required = _extension_sources(declaration, lock, development=development)
    if required:
        event["declared_extensions"] = required
    base, tag = obtain("composer:2", ["mirror.gcr.io/library/composer:2"])
    from . import php_platform

    event["base"] = base
    platform = php_platform.contract(root, series)
    toolchain = php_platform.glibc(root, platform, event, required, tag)
    spec = (ROOT / "scripts" / "fusion-runner" / "Dockerfile.composer").read_text()
    if toolchain:
        base, tag = toolchain
        spec = 'ARG BASE=composer:2\nFROM $BASE\n'
    recipe = (
        spec
        + "\nCOPY --chown=65534:65534 composer.json composer.lock /deps/\nWORKDIR /deps\nENV COMPOSER_CACHE_DIR=/opt/replay\n"
    )
    recipe += r"""RUN --network=none php /usr/bin/composer --no-plugins --no-scripts validate --no-check-publish --no-check-all --check-lock
COPY --chown=65534:65534 cache/ /opt/replay/
RUN --network=none php /usr/bin/composer --no-plugins --no-scripts install --no-progress --no-dev --no-interaction --no-autoloader --prefer-dist && php /usr/bin/composer --no-plugins --no-scripts check-platform-reqs --no-dev && rm -rf /opt/replay/files
"""
    extra = {"php$SERIES-" + name[4:] for name in required}
    if framework:
        require(runtime is None and vendor == "vendor", "依赖安装方式不匹配")
        extra.add("php$SERIES-xsl")
        if development:
            # Reconstruct the supported package set from locked requirements,
            # CI and optional dependencies corroborated by the deployment.
            recipe = recipe.replace(" --no-dev", "")
            extra.add("icu-data-full")
            corroborated = php_platform.supplement(root, platform, NATIVE_EXTENSIONS)
            extra.update("php$SERIES-" + name for name in corroborated)
            sources=[]
            for yml in sorted((root/".github/workflows").glob("*.y*ml")):
                if yml.is_symlink() or not yml.is_file():continue
                for line in yml.read_text(errors="replace").splitlines():
                    if found:=re.fullmatch(r"\s*extensions:\s*([\w,-]+(?:\s+[\w,-]+)*)\s*",line):
                        names=[x.strip() for x in found[1].split(",")]
                        if "ldap" in names:
                            extra.add("php$SERIES-ldap")
                            sources.append(dict(path=yml.relative_to(root).as_posix(),
                                                sha256=hashlib.sha256(yml.read_bytes()).hexdigest()))
            event.update(ci_extensions=sources)
            event["runtime_check"] = "check-platform-reqs"
        event["framework"] = ("laravel" if "laravel/framework" in packages
                              else "symfony" if "symfony/runtime" in packages else "composer")
    if extra and not toolchain:
        anchor = '"php$SERIES-exif"'
        require(recipe.count(anchor) == 1, "PHP 解释器扩展安装位置不明确")
        event["native_packages"] = sorted(extra)
        recipe = recipe.replace(anchor, anchor + " " + " ".join(f'"{item}"' for item in sorted(extra)))
    event["recipe"] = hashlib.sha256(recipe.encode()).hexdigest()
    if toolchain:
        event["interpreter"] = base
    with tempfile.TemporaryDirectory() as directory:
        dst = Path(directory)
        (dst / "cache").mkdir()
        event["distributions"] = obtain_files(dst / "cache", packages)
        for f in inputs:
            shutil.copyfile(root / f, dst / f)
        (dst / "Dockerfile").write_text(recipe)
        key = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
        image_tag = "yz-deps:composer-" + key[:20]
        ident = local(image_tag)
        if not ident:
            require(local(tag) == base, "Composer 镜像发生变化")
            task = subprocess.run(
                [
                    "docker",
                    "build",
                    "--progress=plain",
                    "--pull=false",
                    "--build-arg",
                    "BASE=" + tag,
                    "--build-arg",
                    "SERIES=" + series,
                    "-t",
                    image_tag,
                    directory,
                ],
                capture_output=True,
                timeout=650,
            )
            if task.returncode:
                raw = task.stderr
                event["diagnostic_sha256"] = hashlib.sha256(raw).hexdigest()
                if b"lock file is not up to date" in raw:
                    reason = "锁与清单不同步"
                elif b"requires php " in raw or b"requires ext-" in raw or b"requires PHP extension ext-" in raw:
                    reason = "运行时版本或扩展不满足"
                elif b"network disabled" in raw or b"Failed to download" in raw:
                    reason = "离线依赖缓存不完整"
                else:
                    reason = diagnostic(raw)
                event["reason"] = reason
                raise ValueError("Composer 隔离安装失败 " + reason)
            require(local(tag) == base, "构建过程中 PHP 工具链镜像已变化")
            ident = local(image_tag)
        require(ident, "Composer 依赖镜像不可用")
        event.update(image=ident, state="installed", image_tag=image_tag)
    return ident, vendor


def sample_copy(root):
    """Accept only a literal copy instruction from onboarding docs to a non-existent config."""
    docs = [
        x
        for x in root.iterdir()
        if x.is_file()
        and not x.is_symlink()
        and re.fullmatch(r"(?i)(?:readme|install|setup)(?:\.(?:md|rst|txt))?", x.name)
    ]
    results = []
    token = (
        r"([a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*/[a-zA-Z0-9_-]+\.php|[a-zA-Z0-9_-]+\.php)"
    )
    for doc in docs:
        for n, line in enumerate(doc.read_text(errors="replace").splitlines(), 1):
            m = re.match(
                r"(?i)^\s*(?:[-*+]\s+)?(?:copy|cp)\s+"
                + token
                + r"\s+(?:to\s+)?"
                + token
                + r"(?=\s|$)",
                line.replace(chr(96), ""),
            )
            if not m:
                continue
            src, dest = map(Path, m.groups())
            extension = re.fullmatch(
                r"(.+?)[-_](?:example|sample|dist|default|template)\.php",
                src.name,
                re.IGNORECASE,
            )
            if (
                not extension
                or dest.name != extension[1] + ".php"
                or "config" not in dest.name.lower()
                or not (root / src).is_file()
                or (root / src).is_symlink()
                or (root / dest).exists()
                or (root / dest).is_symlink()
                or not (root / dest).parent.is_dir()
            ):
                continue
            if any(
                not (root / f).resolve().is_relative_to(root.resolve())
                for f in (src, dest)
            ):
                continue
            results.append(
                dict(source=str(src), destination=str(dest), document=doc.name, line=n)
            )
    if len({(i["source"], i["destination"]) for i in results}) == 1:
        return results[0]


# Used only on a private, writable copy after the checkout has been mounted read-only.
MOUNT = (
    "cmp /deps/composer.json composer.json; cmp /deps/composer.lock composer.lock; "
    'test ! -e "$3"; mkdir -p "$(dirname "$3")"; cp -R "/deps/$3" "$3"; '
    "php /usr/bin/composer --no-plugins --no-scripts dump-autoload --no-dev --no-interaction; "
    'test -f "$3/autoload.php"; '
)
