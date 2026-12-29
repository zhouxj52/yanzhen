"""Synthetic Flask build declarations, offline worker protocol and transfer failures."""

from __future__ import annotations

import io
import json
import tarfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import flask_assets as fa


@pytest.fixture(autouse=True)
def no_container(monkeypatch):
    monkeypatch.setattr(fa.runtime_observation, "memory_events", lambda *_: None)
    monkeypatch.setattr(
        fa, "docker", lambda *a, **k: pytest.fail("unexpected container")
    )
    monkeypatch.setattr(
        fa, "workspace", lambda *a, **k: pytest.fail("unexpected workspace")
    )


IMAGE = "sha256:" + "c" * 64
PYTHON = "sha256:" + "b" * 64
JS = """
import {readFileSync} from 'fs';
import {WebpackManifestPlugin} from 'webpack-manifest-plugin';
const cfg = JSON.parse(readFileSync('./project-inputs.json'));
export default {
    output: { path:cfg.locations.directory, publicPath:cfg.locations.url },
    plugins: [new WebpackManifestPlugin({fileName:'web.json',publicPath:cfg.locations.url})],
};
"""
PY = """
import subprocess,sys,json
def get_settings(base='/'):
    raise AssertionError('Never run on the host')
def generate():
    filename = 'project-inputs.json'
    inputs = get_settings()
    with open(filename,'w') as stream:
        json.dump(inputs,stream)
    target = inputs['links']
    subprocess.check_call([sys.executable, 'tools/export.py', '--output', target])
    subprocess.check_call(['./node_modules/.bin/webpack','--mode','production'])
"""
EXPORT = """
import os
from sample.site import factory
if not os.environ.get('TOOL_NO_GIT'):
    subprocess.check_call(['git','status'])
def export():
    return factory().url_map
"""
FLASK = """
from flask import Flask

def factory():
    app = Flask('sample', static_folder='files')
    app.config['WEBPACKEXT_MANIFEST_PATH']='assets/web.json'
    return app
"""
DATA = {
    "locations": {"directory": "/tmp/project/sample/files/assets", "url": "/compiled/"},
    "links": "/tmp/project/routes.json",
}
DEST = "sample/files/assets"


def sample(base):
    root = base / "source"
    (root / "sample/files").mkdir(parents=True)
    (root / "tools").mkdir()
    (root / "tools/compile.py").write_text(PY)
    (root / "tools/export.py").write_text(EXPORT)
    (root / "sample/site.py").write_text(FLASK)
    (root / "webpack.config.mjs").write_text(JS)
    (root / "package.json").write_text("{}")
    packages = {
        "node_modules/" + name: {}
        for name in ("webpack", "webpack-cli", "webpack-manifest-plugin")
    }
    (root / "package-lock.json").write_text(json.dumps({"packages": packages}))
    return SimpleNamespace(
        root=root,
        temp=SimpleNamespace(name=str(base)),
        node_images={".": IMAGE},
        flask_image=PYTHON,
        info={},
        issues=[],
    )


def test_static_binding_uses_real_declarations(tmp_path):
    sb = sample(tmp_path)
    selection = fa.declared(sb.root)
    assert selection["output"] == ["locations", "directory"]
    assert selection["map_field"] == ["links"]
    assert selection["flags"] == ["--mode", "production"]
    assert selection["destination"] == DEST
    assert selection["switches"] == ["TOOL_NO_GIT"]
    assert fa.inputs(sb.root, selection, DATA) == ("/compiled/", "routes.json")
    assert selection["sources"]["tools/compile.py"] == fa.digest(PY.encode())


@pytest.mark.parametrize(
    "issue",
    [
        "link",
        "ambiguous",
        "other",
        "broken",
        "command",
        "watch",
        "map",
        "input",
        "duplicate",
        "existing",
        "unbound",
        "missing",
    ],
)
def test_no_guess_when_sources_are_unbound(tmp_path, issue):
    sb = sample(tmp_path)
    root = sb.root
    if issue == "link":
        (root / "sample/files").rename(tmp_path / "other")
        (root / "sample/files").symlink_to(tmp_path / "other", target_is_directory=True)
    elif issue == "ambiguous":
        (root / "webpack.config.js").write_text(JS)
    elif issue == "other":
        (root / "sample/site.py").write_text(
            FLASK.replace("web.json", "different.json")
        )
    elif issue == "broken":
        (root / "tools/export.py").write_text("this is not python!")
    elif issue == "command":
        (root / "tools/compile.py").write_text(PY.replace("'--mode'", "'--env'"))
    elif issue == "watch":
        (root / "tools/compile.py").write_text(
            PY.replace("'production'", "'production','--watch'")
        )
    elif issue == "map":
        (root / "tools/export.py").write_text(EXPORT.replace(".url_map", ".other"))
    elif issue == "input":
        (root / "tools/compile.py").write_text(
            PY.replace("open(filename,", "open('other.json',")
        )
    elif issue == "duplicate":
        (root / "tools/duplicate.py").write_text(PY)
    elif issue == "existing":
        (root / DEST).mkdir()
    elif issue == "unbound":
        (root / "tools/compile.py").write_text(
            PY.replace("tools/export.py", "../tools/export.py")
        )
    elif issue == "missing":
        (root / "package-lock.json").unlink()
    assert fa.prepare(sb) == []
    assert not sb.info and not sb.issues


@pytest.mark.parametrize("fault", ["url", "map", "existing", "other"])
def test_pregenerated_inputs_do_not_overwrite(tmp_path, fault):
    sb = sample(tmp_path)
    data = json.loads(json.dumps(DATA))
    if fault == "url":
        data["locations"]["url"] = "https://example.org/"
    if fault == "map":
        data["links"] = "/tmp/project/../routes.json"
    if fault == "existing":
        (sb.root / "project-inputs.json").write_text("{}")
    if fault == "other":
        data["locations"]["directory"] = "/tmp/project/other"
    with pytest.raises(ValueError):
        fa.inputs(sb.root, fa.declared(sb.root), data)


def compiled(*, reference="/compiled/bundle.js", extra=None):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:") as archive:
        for name, data in (
            ("bundle.js", b"pass"),
            ("web.json", json.dumps({"main": reference}).encode()),
        ):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        if extra:
            entry = tarfile.TarInfo(extra)
            entry.type = tarfile.SYMTYPE
            entry.linkname = "bundle.js"
            archive.addfile(entry)
    return stream.getvalue()


@pytest.mark.parametrize(
    "fault", ["external", "traversal", "missing", "extra", "conflict"]
)
def test_transfer_rejects_unverified_manifest_atomically(tmp_path, fault):
    sb = sample(tmp_path)
    doc = fa.declared(sb.root)
    raw = compiled()
    if fault == "external":
        raw = compiled(reference="https://example.org/file.js")
    if fault == "traversal":
        raw = compiled(reference="/compiled/../bundle.js")
    if fault == "missing":
        raw = compiled(reference="/compiled/missing.css")
    if fault == "extra":
        raw = compiled(extra="link.js")
    if fault == "conflict":
        (sb.root / DEST).mkdir()
    with pytest.raises(ValueError):
        fa.mount(sb.root, tmp_path / "out", doc, {"prefix": "/compiled/"}, raw)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "fault", ["", "export", "webpack", "rules", "python", "manifest"]
)
def test_prepare_isolated_workers_and_preserve_failure(tmp_path, monkeypatch, fault):
    sb = sample(tmp_path)
    if fault == "python":
        sb.flask_image = None
    workers = []

    @contextmanager
    def worker(root, image, **kw):
        assert root == sb.root
        assert "private_network" not in kw and "loopback" not in kw
        workers.append(image)
        yield "stage-" + str(len(workers))

    def run(*args, **opts):
        if args[0] == "cp":
            assert Path(args[1]).name in ("routes.json", "project-inputs.json")
            assert args[2].startswith("stage-2:/tmp/project/")
            return SimpleNamespace(returncode=0)
        assert args[0] == "exec"
        result = b""
        code = 0
        if "stage-1" in args:
            if "-I" in args:
                data = (
                    DATA
                    if args[-1] == "project-inputs.json"
                    else {"rules": [] if fault == "rules" else ["/u"]}
                )
                result = json.dumps(data).encode()
            else:
                assert "TOOL_NO_GIT=1" in args
                if "tools/export.py" in args and fault == "export":
                    code = 1
                    result = b"ModuleNotFoundError: No module named 'serializer'\nprivate token"
        elif "tar" in args:
            result = (
                compiled(reference="/compiled/missing.js")
                if fault == "manifest"
                else compiled()
            )
        else:
            assert "./node_modules/.bin/webpack" in args
            assert "production" in args and "npx" not in args
            assert "progress" in opts
            code = int(fault == "webpack")
        return SimpleNamespace(stdout=result, returncode=code)

    monkeypatch.setattr(fa, "workspace", worker)
    monkeypatch.setattr(fa, "docker", run)
    monkeypatch.setattr(fa.assets, "mount_modules", lambda *_: None)
    args = fa.prepare(sb)
    row = sb.info["flask_assets"]
    assert not (sb.root / DEST).exists()
    assert "private token" not in json.dumps(row)
    if fault:
        assert not args and row["status"] == "blocked" and sb.issues
        assert not (tmp_path / "flask-static").exists()
        if fault == "export":
            assert row["steps"][-1]["reason"] == "缺少 Python 模块 serializer"
        if fault in {"export", "rules"}:
            assert workers == [PYTHON]
    else:
        assert workers == [PYTHON, IMAGE]
        assert args == [
            "--mount",
            f"type=bind,source={tmp_path.resolve()}/flask-static,target=/run/yz-static,readonly",
        ]
        assert row["status"] == "ready" and row["references"] == 1
        assert (tmp_path / "flask-static" / DEST / "bundle.js").read_bytes() == b"pass"


@pytest.mark.parametrize("kind", ["standard", "local", "alias", "unbound", "dynamic"])
def test_flask_constructor_must_belong_to_flask(tmp_path, kind):
    sb = sample(tmp_path)
    app = FLASK.replace("'sample', static_folder='files'", "__name__")
    (sb.root / "sample/static").mkdir()
    if kind == "alias":
        app = app.replace("import Flask", "import Flask as Site").replace(
            "app = Flask", "app = Site"
        )
    if kind == "local":
        app = app.replace(
            "def factory", "class Site(Flask): pass\ndef factory"
        ).replace("app = Flask", "app = Site")
    if kind == "unbound":
        app = app.replace("app = Flask", "app = OtherFlask")
    if kind == "dynamic":
        app = app.replace("Flask(__name__)", "Flask(__name__, root_path=other)")
    (sb.root / "sample/site.py").write_text(app)
    if kind in ("unbound", "dynamic"):
        with pytest.raises(ValueError):
            fa.declared(sb.root)
    else:
        assert fa.declared(sb.root)["destination"] == "sample/static/assets"


@pytest.mark.parametrize("fault", ["", "extra", "missing", "digest", "link", "image"])
def test_cached_build_must_match_before_reuse(tmp_path, monkeypatch, fault):
    sb = sample(tmp_path)
    schema = fa.declared(sb.root)
    row = {
        "declaration": schema,
        "node": IMAGE,
        "python": PYTHON,
        "prefix": "/compiled/",
    }
    target = tmp_path / "flask-static"
    expected = fa.mount(sb.root, target, schema, row, compiled())
    sb.info["flask_assets"] = row
    monkeypatch.setattr(
        fa, "workspace", lambda *a, **kw: pytest.fail("second build attempted")
    )
    file = target / DEST / "bundle.js"
    if fault == "extra":
        (file.parent / "extra.js").write_bytes(b"extra")
    if fault == "missing":
        file.unlink()
    if fault == "digest":
        file.write_bytes(b"fail")
    if fault == "link":
        (file.parent / "alias").symlink_to(file)
    if fault == "image":
        sb.node_images["."] = PYTHON
    if fault:
        assert not fa.prepare(sb)
        assert sb.info["flask_assets"]["status"] == "blocked"
        assert sb.info["flask_assets_history"][-1]["status"] == "ready"
    else:
        assert fa.prepare(sb) == expected
        assert sb.info["flask_assets"]["rechecks"] == 1


@pytest.mark.parametrize(
    "code,events,oom",
    [
        (137, [3, 4], True),
        (137, [1, 1], False),
        (143, [None, None], False),
        (137, [8, 1], False),
        (0, [0, 1], True),
    ],
)
def test_memory_kill_requires_new_cgroup_event(
    tmp_path, monkeypatch, code, events, oom
):
    data = iter(({"oom_kill": n} if n is not None else None) for n in events)
    monkeypatch.setattr(fa.runtime_observation, "memory_events", lambda *_: next(data))
    monkeypatch.setattr(
        fa, "docker", lambda *a, **k: SimpleNamespace(returncode=code, stdout=b"")
    )
    row = {"steps": []}
    with pytest.raises(ValueError):
        fa.run_step(row, "webpack", ("exec", "job"), "webpack")
    result = row["steps"][0]
    assert ("内存不足终止事件" in result["reason"]) == oom
    assert bool(result["resources"].get("oom_kill_delta")) == oom
    assert result["exit_code"] == code


@pytest.mark.parametrize(
    "total,limit",
    [
        (None, 5000),
        ("invalid", 5000),
        (8 << 30, 5000),
        ((84 * (1 << 30)) // 10, 5000),
        ((84 * (1 << 30)) // 10 + 1, 6656),
        (18 << 30, 6656),
    ],
)
def test_web_production_budget_retains_isolation_and_limits(
    tmp_path, total, limit, monkeypatch
):
    from yanzhen.verifyagent import source_runner

    calls = []

    def operation(*args, **kwargs):
        calls.append(args)
        if args[0] == "info":
            if total is None:
                raise ValueError("unavailable")
            return SimpleNamespace(returncode=0, stdout=str(total).encode())
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(source_runner, "docker", operation)
    receipt = {}
    with source_runner.workspace(
        tmp_path,
        IMAGE,
        compile_tools=True,
        node_compile=True,
        large_build=True,
        watch_build=True,
        long_tests=True,
        webpack_budget=receipt,
    ):
        pass
    assert receipt["memory_mib"] == limit
    command = next(cmd for cmd in calls if cmd[0] == "run")
    assert {
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--cpus=2",
        "--pids-limit=220",
        f"--memory={limit}m",
    } <= set(command)


@pytest.mark.parametrize(
    "extra",
    [
        {"go_compile": True},
        {"private_network": "net"},
        {"loopback": "net"},
        {"compile_tools": False},
        {"watch_build": False},
        {"long_tests": False},
        {"node_compile": False},
        {"webpack_budget": {"memory_mib": 99999}},
    ],
)
def test_web_memory_budget_not_available_for_services_or_tests(
    tmp_path, monkeypatch, extra
):
    from yanzhen.verifyagent import source_runner

    monkeypatch.setattr(
        source_runner, "docker", lambda *a, **kw: pytest.fail("unexpected worker")
    )
    options = {
        "compile_tools": True,
        "node_compile": True,
        "large_build": True,
        "watch_build": True,
        "long_tests": True,
        "webpack_budget": {},
        **extra,
    }
    with pytest.raises(ValueError), source_runner.workspace(tmp_path, IMAGE, **options):
        pytest.fail("unexpected success")


@pytest.mark.parametrize(
    "fault",
    [
        "",
        "missing",
        "alias",
        "untracked",
        "duplicate",
        "empty",
        "nul",
        "format",
        "wrong_package",
        "entry",
        "entry_missing",
        "lock_changed",
        "nontext",
        "not_notice",
        "not_script",
        "unrelated",
        "other_missing",
        "parent",
        "unsafe",
    ],
)
def test_static_copied_package_documents_are_present_verified_and_not_served(
    tmp_path, fault
):
    sb = sample(tmp_path)
    root = sb.root
    lock = json.loads((root / "package-lock.json").read_bytes())
    lock["packages"]["node_modules/@ui/widgets"] = {"version": "2.0.0"}
    (root / "package-lock.json").write_text(json.dumps(lock))
    schema = fa.declared(root)
    prefix = "vendor/widgets/"
    manual = prefix + {
        "not_notice": "output.md",
        "unsafe": "setup.py",
        "parent": "../README.md",
    }.get(fault, "README.md")
    meta = prefix + "package.json"
    main = prefix + "lib/main.js"
    manifest = {n: "/compiled/" + n for n in (manual, meta, main)}
    if fault == "alias":
        manifest["main.js"] = manifest.pop(manual)
    if fault == "untracked":
        manifest.pop(meta)
    if fault == "other_missing":
        manifest["other.css"] = "/compiled/other.css"
    if fault == "entry_missing":
        manifest.pop(main)
    if fault == "lock_changed":
        (root / "package-lock.json").write_text("{}")
    pkg = {
        "name": "@ui/widgets",
        "version": "1.9.2" if fault == "wrong_package" else "2.0.0",
        "main": {
            "entry": "missing.js",
            "unrelated": "../main.js",
            "not_script": "package.json",
        }.get(fault, "./lib/main.js"),
    }
    contents = [
        (meta, json.dumps(pkg).encode()),
        (main, b"let x = 1"),
        ("web.json", json.dumps(manifest).encode()),
    ]
    if fault != "missing":
        contents.append(
            (
                manual,
                {
                    "empty": b"",
                    "format": b"  \t\n",
                    "nontext": b"\xff",
                    "nul": b"ok\0",
                }.get(fault, b"docs"),
            )
        )
    if fault == "duplicate":
        contents.append((manual, b"duplicate"))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:") as tar:
        for path, body in contents:
            item = tarfile.TarInfo(path)
            item.size = len(body)
            tar.addfile(item, io.BytesIO(body))
    out = tmp_path / "out"
    row = {"prefix": "/compiled/"}
    if fault:
        with pytest.raises(ValueError):
            fa.mount(root, out, schema, row, raw.getvalue())
        assert not out.exists()
        return
    fa.mount(root, out, schema, row, raw.getvalue())
    assert row["references"] == 2 and row["manifest_entries"] == 3
    assert row["unserved_documents"] == [
        {"path": manual, "served": False, "size": 4, "sha256": fa.digest(b"docs")}
    ]
    assert not (out / DEST / manual).exists()
    assert json.loads((out / DEST / "web.json").read_bytes()) == manifest
    fa.verify_previous(out, root, row)
