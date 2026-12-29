"""Synthetic VitePress projects and a fake Docker CLI only."""

import base64
import json
import shutil
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import assets, native, runtime_observation, sandbox
from yanzhen.acceptanything import npm_build_tools as builder

BASE = "sha256:" + "a" * 64
BUILT = "sha256:" + "b" * 64
NODE = "sha256:" + "c" * 64
LOCK = "d" * 64
TASK = "npm-build-abcd"
SOURCE = "e" * 64
DIRECTORY = "manual/site"
GIT = "2.55.7"
WARNING = b"(!) Your Vite config uses features that are unsupported by `configLoader: 'native'`"


@pytest.fixture
def sb(tmp_path, monkeypatch):
    def forbid(*a, **kw):
        pytest.fail("unexpected Docker or command")

    for target, key in [
        (sandbox, "call"),
        (sandbox, "local"),
        (native, "docker"),
        (assets, "docker"),
        (native, "workspace"),
    ]:
        monkeypatch.setattr(target, key, forbid)
    site = tmp_path / DIRECTORY
    site.mkdir(parents=True)
    pkg = {
        "scripts": {"build": "npm run docs", "docs": "vitepress build"},
        "devDependencies": {"vitepress": "^2.0.0-alpha.1"},
    }
    (site / "package.json").write_text(json.dumps(pkg))
    info = {
        "version": "2.0.0-alpha.3",
        "bin": {"vitepress": "bin/vitepress.js"},
        "integrity": "sha512-" + base64.b64encode(bytes(64)).decode(),
        "resolved": "https://registry.npmjs.org/vitepress/-/vitepress-2.0.0-alpha.3.tgz",
    }
    table = {
        "lockfileVersion": 3,
        "packages": {
            "": {"devDependencies": pkg["devDependencies"]},
            "node_modules/vitepress": info,
        },
    }
    (site / "package-lock.json").write_text(json.dumps(table))
    return NS(
        root=tmp_path,
        project={
            "id": "sample",
            "source_sha256": SOURCE,
            "workdirs": {TASK: DIRECTORY, "npm-build": ".", "jest": DIRECTORY},
            "runners": {TASK: BASE, "npm-build": BASE, "jest": BASE},
        },
        info={
            "snapshot": SOURCE,
            "dependencies": [
                {
                    "image": BASE,
                    "stack": "js",
                    "source": "cached",
                    "manifest": LOCK,
                    "files": ["package.json", "package-lock.json"],
                }
            ],
            "warnings": [],
        },
    )


@pytest.mark.parametrize(
    "case",
    [
        "script",
        "shell",
        "cycle",
        "lock",
        "missing",
        "alias",
        "digest",
        "untracked",
        "secondary",
        "invalid",
        "non_npm",
        "mixed",
        "path",
        "symlink",
    ],
)
def test_unrelated_or_ambiguous_build_will_not_launch_tools(sb, case):
    site = sb.root / DIRECTORY
    pkg, lock = site / "package.json", site / "package-lock.json"
    data = json.loads(pkg.read_bytes())
    table = json.loads(lock.read_bytes())
    entry = table["packages"]["node_modules/vitepress"]
    if case == "shell":
        data["scripts"]["docs"] += " && true"
    if case == "script":
        data["scripts"]["docs"] = "vite build"
    if case == "cycle":
        data["scripts"]["docs"] = "npm run build"
    if case == "lock":
        del table["packages"]["node_modules/vitepress"]
    if case == "alias":
        entry["resolved"] = "https://example.com/lib.tgz"
    if case == "digest":
        entry["integrity"] = "bad"
    if case == "untracked":
        table["packages"][""] = {}
    if case == "secondary":
        entry["optional"] = True
    if case == "non_npm":
        data["packageManager"] = "pnpm@11.0.0"
    if case == "mixed":
        (site / "yarn.lock").touch()
    if case == "path":
        sb.project["workdirs"][TASK] = str(site)
    pkg.write_text(json.dumps(data))
    lock.write_text(json.dumps(table))
    if case == "invalid":
        pkg.write_text("{")
    if case == "missing":
        lock.unlink()
    if case == "symlink":
        lock.rename(site / "saved")
        lock.symlink_to(site / "saved")
    builder.prepare(sb)
    assert "npm_build_tools" not in sb.project


def mock_cli(sb, monkeypatch, problem="", cached=False):
    task = sb.project["workdirs"][TASK]
    tags = {"node:22-alpine": NODE, "yz-deps:js-" + LOCK[:12]: BASE}
    calls = []
    prepared = cached
    spec, _ = builder.declaration(sb.root, task)

    def lookup(tag):
        if tag.startswith("yz-deps:docs-"):
            return BUILT if prepared else None
        if prepared and problem == "changed_tag" and tag.startswith("yz-deps:js-"):
            return BUILT
        return tags.get(tag)

    def call(*args, **kw):
        nonlocal prepared
        calls.append(args)
        if args[0] == "image":
            ident = tags.get(args[-1], args[-1])
            if ident not in (NODE, BASE, BUILT):
                raise ValueError("missing")
            config = {
                "Env": ["NODE_VERSION=22"],
                "User": "65534:65534",
                "WorkingDir": "/deps",
            }
            layers = [NODE]
            if ident == NODE:
                config.update(User=None, WorkingDir="/")
                if problem == "onbuild":
                    config["OnBuild"] = ["COPY unsafe"]
            else:
                layers.append(ident)
            if ident == BASE and problem == "origin":
                config["Env"].append("BAD=sensitive")
            if ident == BUILT and problem == "user":
                config["User"] = "0"
            if ident == BUILT and problem == "layers":
                layers[0] = BASE
            arch = "arm64" if ident == BASE and problem == "arch" else "amd64"
            return json.dumps(
                {
                    "Id": ident,
                    "Os": "linux",
                    "Architecture": arch,
                    "RootFS": {"Layers": layers},
                    "Config": config,
                }
            )
        if args[0] == "build":
            assert not prepared
            assert args[1:3] == ("--pull=false", "--platform=linux/amd64")
            assert [p.name for p in Path(args[-1]).iterdir()] == ["Dockerfile"]
            content = (Path(args[-1]) / "Dockerfile").read_text()
            assert content.splitlines() == [
                "FROM node:22-alpine",
                'RUN ["/sbin/apk", "add", "--no-cache", "--no-scripts", "git"]',
                "WORKDIR /deps",
                "COPY --from=yz-deps:js-" + LOCK[:12] + " /deps/ /deps/",
                "USER 65534:65534",
            ]
            if problem == "installer":
                raise ValueError("sensitive build failure")
            prepared = True
            return ""
        assert (
            args[0] == "run"
            and "--network=none" in args
            and "--read-only" in args
            and "--user=65534:65534" in args
        )
        if "--entrypoint=node" in args:
            return json.dumps(
                {
                    "tree_sha256": "2" * 64
                    if BUILT in args and problem == "tree"
                    else "3" * 64,
                    "package_sha256": spec["package_sha256"],
                    "lock_sha256": spec["lock_sha256"],
                    "required": 1,
                    "installed": 1,
                    "omitted_optional": 0,
                }
            )
        assert args[-3:] == ("--entrypoint=/usr/bin/git", BUILT, "--version")
        return "git version " + GIT if problem != "version" else "sensitive output"

    monkeypatch.setattr(sandbox, "local", lookup)
    monkeypatch.setattr(sandbox, "call", call)
    return calls


@pytest.mark.parametrize("cached", [False, True])
def test_docs_build_only_rechecks_identity_and_lock_even_for_cache(
    sb, monkeypatch, cached
):
    calls = mock_cli(sb, monkeypatch, cached=cached)
    builder.prepare(sb)
    assert sb.project["runners"] == {TASK: BUILT, "npm-build": BASE, "jest": BASE}
    row = sb.info["dependencies"][-1]
    assert row["git"] == GIT and not row["history"] and row["phase"] == "verified"
    assert row["warning"] in sb.info["warnings"]
    assert builder.receipt(sb.project, TASK, sb.root, DIRECTORY, BUILT) == {
        "npm_build_tools": row
    }
    assert sum(op[0] == "build" for op in calls) == int(not cached)
    assert sum("--entrypoint=node" in op for op in calls) == 2
    assert not (sb.root / ".git").exists()


@pytest.mark.parametrize(
    "problem",
    [
        "onbuild",
        "origin",
        "layers",
        "arch",
        "user",
        "tree",
        "installer",
        "changed_tag",
        "version",
        "missing",
        "snapshot",
        "foreign",
    ],
)
def test_inconclusive_toolchain_preserves_the_original_runner(sb, monkeypatch, problem):
    calls = mock_cli(sb, monkeypatch, problem)
    if problem == "missing":
        sb.info["dependencies"].clear()
    if problem == "snapshot":
        sb.info["snapshot"] = "0" * 64
    if problem == "foreign":
        sb.info["dependencies"][0]["source"] = "external"
    builder.prepare(sb)
    row = sb.info["dependencies"][-1]
    assert row["state"] == "unavailable" and sb.project["runners"][TASK] == BASE
    assert "sensitive" not in str(row)
    assert builder.receipt(sb.project, TASK, sb.root, DIRECTORY, BASE) == {
        "npm_build_tools": row
    }
    if problem in {"onbuild", "origin", "arch", "missing", "snapshot", "foreign"}:
        assert not any(x[0] == "build" for x in calls)


@pytest.mark.parametrize(
    "field",
    [
        "manifest",
        "history",
        "image",
        "phase",
        "state",
        "snapshot",
        "runner",
        "scope",
        "protocol",
        "npm_verifier",
        "recipe_sha256",
        "warning",
        "git",
    ],
)
def test_receipt_rejects_drift(sb, monkeypatch, field):
    mock_cli(sb, monkeypatch)
    builder.prepare(sb)
    sb.project["npm_build_tools"][TASK][field] = "changed"
    with pytest.raises(ValueError):
        builder.receipt(sb.project, TASK, sb.root, DIRECTORY, BUILT)


@pytest.mark.parametrize("case", ["pass", "missing", "history", "other"])
def test_real_native_path_no_suppression_or_synthetic_checkout(sb, monkeypatch, case):
    mock_cli(sb, monkeypatch, "installer" if case == "missing" else "")
    builder.prepare(sb)
    monkeypatch.setattr(
        native,
        "copy_snapshot",
        lambda _, p: shutil.copytree(sb.root, p, dirs_exist_ok=True),
    )

    def worker(path, image, **kwargs):
        assert not (path / ".git").exists()
        assert image == (BASE if case == "missing" else BUILT)
        assert kwargs["private_network"] is None
        return nullcontext("worker")

    monkeypatch.setattr(native, "workspace", worker)
    monkeypatch.setattr(assets, "mount_modules", lambda *a, **kw: None)
    monkeypatch.setattr(runtime_observation, "memory_events", lambda *a: None)

    def run(*args, **kw):
        assert args[-5:] == ("npm", "--offline", "--no-audit", "run", "build")
        data = {
            "pass": b"",
            "missing": b"Error: spawnSync git ENOENT",
            "history": b"fatal: not a git repository",
            "other": b"failed",
        }[case]
        return NS(
            stdout=WARNING + b"\n" + data + b"\nprivate information",
            returncode=int(case != "pass"),
        )

    monkeypatch.setattr(native, "docker", run)
    result = native.execute(sb.project, TASK)
    assert result["complete"] == (case == "pass")
    assert result["image"] == sb.project["runners"][TASK]
    assert result["build_warnings"] and result["npm_build_tools"]["history"] is False
    assert "private information" not in str(result)
    assert result["tests"][0]["status"] == ("passed" if case == "pass" else "error")
    assert result["metrics"]["tests.failed"] == 0
    if case == "missing":
        assert "启动 Git" in result["diagnostic"]
    if case == "history":
        assert "Git 仓库元数据" in result["diagnostic"]
    if case == "other":
        assert result["diagnostic"] == "未归类的构建错误"


@pytest.mark.parametrize(
    "field",
    [
        "required",
        "installed",
        "omitted_optional",
        "lock_sha256",
        "package_sha256",
        "tree_sha256",
    ],
)
def test_tree_numbers_and_digest_are_bound_before_build(sb, monkeypatch, field):
    mock_cli(sb, monkeypatch)
    builder.prepare(sb)
    sb.project["npm_build_tools"][TASK]["tree"][field] = (
        -1 if not field.endswith("sha256") else "corrupt"
    )
    with pytest.raises(ValueError):
        builder.receipt(sb.project, TASK, sb.root, DIRECTORY, BUILT)


@pytest.mark.parametrize("problem", ["", "installer"])
def test_repeated_preparation_never_stacks_tools_on_a_previous_derived_image(
    sb, monkeypatch, problem
):
    mock_cli(sb, monkeypatch)
    builder.prepare(sb)
    mock_cli(sb, monkeypatch, problem)
    builder.prepare(sb)
    row = sb.project["npm_build_tools"][TASK]
    assert row["base"] == BASE and row["image"] == (BASE if problem else BUILT)
    assert sb.info["warnings"].count(builder.WARNING) == 1
    assert builder.receipt(sb.project, TASK, sb.root, DIRECTORY, row["image"])


def test_later_runtime_selection_keeps_the_build_separate(sb, monkeypatch):
    mock_cli(sb, monkeypatch)
    builder.prepare(sb)
    with pytest.raises(ValueError, match="Node 服务启动"):
        sandbox.Sandbox.node(sb, "manual", sb.root / DIRECTORY, DIRECTORY, BASE)
    assert sb.project["runners"] == {TASK: BUILT, "npm-build": BASE, "jest": BASE}


@pytest.mark.parametrize(
    "tag",
    [
        "node:current",
        "node:alpine",
        "user/node:22-alpine",
        "node:22-alpine\nRUN echo bad",
    ],
)
def test_no_recipe_input_from_project(tag):
    with pytest.raises(ValueError):
        builder.recipe(tag, "yz-deps:js-" + LOCK[:12])
    with pytest.raises(ValueError):
        builder.recipe("node:22-alpine", tag)


def test_precise_environmental_notices_only():
    assert "启动 Git" in native.build_issue(b"spawn git ENOENT", 1, {})
    assert "内存" in native.build_issue(b"spawn git ENOENT", 1, {"oom_kill_delta": 1})
    for data in (
        b"synthetic message: spawn git ENOENT",
        b"spawn git ENOENTx",
        b"spawn custom ENOENT",
    ):
        assert "启动 Git" not in native.build_issue(data, 1, {})
    assert builder.notices(b"unrelated warning") == {}


@pytest.fixture(scope="module")
def reviewer():
    import runpy

    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")[
        "verify_npm_build_tools"
    ]


@pytest.mark.parametrize(
    "fault",
    [
        "",
        "unavailable",
        "legacy",
        "missing",
        "layer",
        "history",
        "declaration",
        "startup",
        "counts",
        "tag",
        "output",
        "command",
        "copy",
        "status",
        "warning",
        "lock",
        "version",
        "verify",
        "source",
        "tool",
        "broken",
        "installer",
        "missing-task",
        "missing-result",
    ],
)
def test_standalone_review_detects_tampering(sb, monkeypatch, reviewer, fault):
    from copy import deepcopy

    mock_cli(
        sb, monkeypatch, "installer" if fault in ("unavailable", "installer") else ""
    )
    if fault != "legacy":
        builder.prepare(sb)
    p = {"project": sb.project, "automation": {"environment": sb.info}}
    report = {
        "format": "build",
        "workdir": DIRECTORY,
        "image": sb.project["runners"][TASK],
        "command": ["npm", "--offline", "--no-audit", "run", "build"],
        "output_prefix_sha256": "c" * 64,
        "tests": [{"id": TASK, "status": "passed"}],
        "exit_code": 0,
        "complete": True,
        "resources": {},
        "preparation": [],
        **builder.notices(WARNING),
    }
    tasks = [
        {
            "id": "native-" + TASK,
            "state": "completed",
            "report_ref": "native.json",
            "report": report,
        }
    ]
    if fault == "legacy":
        reviewer(tasks, p, None)
        return
    row = sb.project["npm_build_tools"][TASK]
    report["npm_build_tools"] = row
    if fault in ("", "unavailable"):
        reviewer(tasks, p, None)
        reviewer(tasks, p, sb.root)
        return
    if fault == "missing-task":
        tasks.clear()
    if fault == "missing-result":
        report["tests"].clear()
    if fault == "missing":
        del report["npm_build_tools"]
    if fault == "layer":
        row["recipe_sha256"] = "c" * 64
    if fault == "history":
        row["history"] = True
    if fault == "declaration":
        row["declaration"]["workdir"] = "."
    if fault == "startup":
        report["preparation"] = [{"exit_code": 1}]
    if fault == "counts":
        row["tree"]["installed"] = 2
    if fault == "tag":
        row["node"] = "node:latest"
    if fault == "output":
        report["output_prefix_sha256"] = ""
    if fault == "command":
        report["command"] = ["true"]
    if fault == "copy":
        report["npm_build_tools"] = deepcopy(row)
        report["npm_build_tools"]["git"] = "3.0.0"
    if fault == "status":
        report["exit_code"] = 1
    if fault == "warning":
        sb.info["warnings"].clear()
    if fault == "lock":
        row["tree"]["lock_sha256"] = "f" * 64
    if fault == "version":
        row["declaration"]["version"] = "1.0.0"
    if fault == "verify":
        row["npm_verifier"] = "a" * 64
    if fault == "source":
        path = sb.root / DIRECTORY / "package.json"
        path.write_text(path.read_text().replace("vitepress build", "vitepress dev"))
        row["declaration"]["package_sha256"] = row["tree"]["package_sha256"] = (
            builder.sha(path.read_bytes())
        )
    if fault == "tool":
        sb.info["dependencies"][0]["source"] = "external"
    if fault == "broken":
        report["resources"]["oom_kill_delta"] = 1
    if fault == "installer":
        row["image"] = BUILT
    with pytest.raises(ValueError):
        reviewer(tasks, p, sb.root)
