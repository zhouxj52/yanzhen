"""Regression coverage for mixed stacks, manifests and native interruption evidence."""

import base64
from copy import deepcopy
import hashlib
import json
import runpy

import pytest

from yanzhen.acceptanything import (
    environments,
    python_layout as layout,
    python_node as pn,
    restoration,
    runtime_observation as obs,
)
from yanzhen.verifyagent.schema import digest


@pytest.fixture(scope="module")
def review():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def write(root, path, text):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_django_test_cwd_declared_scope(tmp_path):
    app = tmp_path / "src"
    (app / "tests").mkdir(parents=True)
    cfg = write(
        tmp_path, "pyproject.toml", '[tool.pytest.ini_options]\ntestpaths="src/tests"\n'
    )
    assert layout.django_test_root(tmp_path, app) == tmp_path
    (tmp_path / "other").mkdir()
    (app / "bad").symlink_to(tmp_path / "other")
    for raw in [
        '"src/../other"',
        '"src/bad"',
        '["src/tests","other"]',
        '"/src/tests"',
        "2",
        '""',
        '"src/*.py"',
    ]:
        cfg.write_text("[tool.pytest.ini_options]\ntestpaths=" + raw)
        assert layout.django_test_root(tmp_path, app) == app
    cfg.write_text('[tool.pytest]\ntestpaths=["src/tests"]')
    write(app, "pytest.ini", "[pytest]")
    assert layout.django_test_root(tmp_path, app) == app


def dev_lock(tmp_path):
    write(
        tmp_path,
        "pyproject.toml",
        """[project]
name="sample"
[project.optional-dependencies]
dev=["suites"]
""",
    )
    return write(
        tmp_path,
        "uv.lock",
        """[[package]]
name="sample"
source={editable="."}
[package.optional-dependencies]
dev=[{name="suites"}]
[[package]]
name="suites"
version="1.0"
source={registry="https://pypi.org/simple"}
dependencies=[{name="thing"}, {name="sys"}]
[[package]]
name="thing"
version="1.2"
source={registry="https://pypi.org/simple"}
wheels=[{url="not-a-download"}]
[[package]]
name="sys"
version="2.0"
source={registry="https://pypi.org/simple"}
wheels=[{url="ignored"}]
[[package]]
name="prod"
version="2.0"
source={registry="https://pypi.org/simple"}
wheels=[{url="ignored"}]
""",
    )


def test_locked_imports_must_come_from_static_test_dependency(tmp_path):
    lock = dev_lock(tmp_path)
    write(tmp_path, "src/prod.py", "import thing")
    assert not environments.imported_extras(tmp_path, [])
    write(tmp_path, "src/tests/test_one.py", "import thing, sys, prod")
    assert environments.imported_extras(tmp_path, []) == ["thing==1.2"]
    local = write(tmp_path, "src/thing.py", "")
    assert not environments.imported_extras(tmp_path, [])
    local.unlink()
    lock.write_text(
        lock.read_text().replace("https://pypi.org/simple", "https://invalid.invalid")
    )
    assert not environments.imported_extras(tmp_path, [])


@pytest.mark.parametrize(
    "change", ["marker", "double", "extra_group", "unrelated", "editable"]
)
def test_no_ambiguous_dev_install(tmp_path, change):
    lock = dev_lock(tmp_path)
    raw = lock.read_text()
    raw = {
        "marker": raw.replace('{name="thing"}', '{name="thing", marker="test"}'),
        "double": raw + '\n[[package]]\nname="thing"\nversion="1.3"',
        "extra_group": raw.replace("dev=", "demo="),
        "unrelated": raw.replace('name="sample"', 'name="not-here"'),
        "editable": raw.replace('editable="."', 'editable="./extra"'),
    }[change]
    lock.write_text(raw)
    assert not layout.locked_test_imports(tmp_path, set(), {"thing"})


def build_inputs(root):
    write(
        root,
        "pyproject.toml",
        """[project]
name="example-db"
version="1.0"
[build-system]
build-backend="wrap"
backend-path=["build"]
[tool.setuptools.packages.find]
where=["src"]
""",
    )
    write(
        root,
        "build/wrap.py",
        """def build_wheel():
    from widget.assets import compile as go
    go()
""",
    )
    helper = write(
        root,
        "src/widget/assets.py",
        """from pathlib import Path
import subprocess
# Reading this module on the host must never evaluate its body.
raise RuntimeError("do not execute")
HERE=Path(__file__).resolve().parent
WHERE=HERE/"ui"
def compile():
    subprocess.check_call(["npm", "ci"], cwd=WHERE)
    subprocess.run(["npm", "run", "build"], cwd=WHERE, check=True)
""",
    )
    write(root, "src/widget/ui/package.json", '{"scripts":{"build":"bundle"}}')
    write(
        root,
        "src/widget/ui/package-lock.json",
        '{"lockfileVersion":3,"packages":{"":{}}}',
    )
    return helper


def test_build_declaration_never_executes_and_excludes_code(tmp_path):
    build_inputs(tmp_path)
    detail, files = pn.declaration(tmp_path)
    assert detail["frontend"] == "src/widget/ui"
    assert "src/widget/assets.py" in detail["sources"]
    assert set(files) == {"package.json", "package-lock.json"}


@pytest.mark.parametrize(
    "bad", ["ambiguous", "dynamic", "shell", "outside", "rc", "command", "symlink"]
)
def test_no_invalid_python_toolchain(tmp_path, bad):
    helper = build_inputs(tmp_path)
    data = helper.read_text()
    if bad == "ambiguous":
        write(tmp_path, "widget/assets.py", data)
    elif bad == "dynamic":
        helper.write_text(data.replace('HERE/"ui"', 'open("other").read()'))
    elif bad == "shell":
        helper.write_text(data.replace("cwd=WHERE", "cwd=WHERE,shell=True"))
    elif bad == "outside":
        helper.write_text(data.replace('HERE/"ui"', 'HERE/"../../app"'))
    elif bad == "rc":
        write(tmp_path, "src/widget/ui/.npmrc", "")
    elif bad == "symlink":
        helper.rename(helper.with_suffix(".old"))
        helper.symlink_to(helper.with_suffix(".old"))
    else:
        helper.write_text(data.replace('"ci"', '"install"'))
    assert pn.declaration(tmp_path) is None


def package(tmp_path):
    build_inputs(tmp_path)
    py = "sha256:" + "1" * 64
    wheel = "sha256:" + "2" * 64
    p = dict(source_sha256="f" * 64, runners={"wheel": wheel, "django-test": py})
    data = b"Name: example-db\nVersion: 1.0\n\n"
    payload = [
        "example_db-1.0-py3-none-any.whl",
        "a" * 64,
        "example_db-1.0.dist-info/METADATA",
        base64.b64encode(data).decode(),
    ]
    return p, payload


@pytest.mark.parametrize(
    "idx,value",
    [
        (0, "x.whl"),
        (1, "abcd"),
        (2, "../dist-info/METADATA"),
        (3, "bW9jaw=="),
        (3, "bad!"),
    ],
)
def test_wheel_mismatch(tmp_path, idx, value):
    p, r = package(tmp_path)
    r[idx] = value
    with pytest.raises(ValueError):
        pn.validate_record(json.dumps(r), tmp_path, p)


def test_receipt_binds_metadata_to_source_and_image(tmp_path):
    p, r = package(tmp_path)
    rec, data = pn.validate_record(json.dumps(r), tmp_path, p)
    store = dict(receipt=rec, data=data)
    with pytest.raises(ValueError):
        pn.materialize(tmp_path, {**p, "source_sha256": "b" * 64}, store)
    with pytest.raises(ValueError):
        pn.materialize(tmp_path, p, dict(store, data=b"altered"))
    pn.materialize(tmp_path, p, store)
    assert (tmp_path / rec["path"]).read_bytes() == data
    with pytest.raises(FileExistsError):
        pn.materialize(tmp_path, p, store)


def test_offline_receipt_cannot_swap_or_omit_packages(tmp_path, review):
    p, r = package(tmp_path)
    rec, data = pn.validate_record(json.dumps(r), tmp_path, p)
    detail, _ = pn.declaration(tmp_path)
    py = p["runners"]["django-test"]
    node = "sha256:" + "9" * 64
    key = p["wheel_toolchain"] = digest([py, node, "c" * 64, detail])
    image = dict(
        **detail,
        stack="python-node",
        source="pep517",
        status="ready",
        base=py,
        node=node,
        recipe="c" * 64,
        manifest=key,
        image=p["runners"]["wheel"],
    )
    plan = dict(project=p, automation=dict(environment=dict(dependencies=[image])))
    tasks = [
        dict(
            id="native-wheel",
            report=dict(
                format="build",
                exit_code=0,
                complete=True,
                image=p["runners"]["wheel"],
                scratch="anonymous_volume",
                distribution=rec,
                preparation=[
                    dict(command=["npm", "offline-cache"], manifest=key, exit_code=0)
                ],
                command=["python", "-P", "-m", "pip", "wheel"],
            ),
        ),
        dict(
            id="native-django-test",
            report=dict(
                image=py,
                preparation=[
                    pn.materialize(tmp_path, p, dict(receipt=deepcopy(rec), data=data))
                ],
            ),
        ),
    ]
    check = review["verify_build_transfer"]
    check(tasks, plan, tmp_path)
    for index, patch in (
        (0, dict(complete=False)),
        (0, dict(image=py)),
        (1, dict(preparation=[])),
    ):
        altered = deepcopy(tasks)
        altered[index]["report"].update(patch)
        with pytest.raises(ValueError):
            check(altered, plan, tmp_path)
    write(tmp_path, "build/wrap.py", "drift")
    with pytest.raises(ValueError):
        check(tasks, plan, tmp_path)


def test_node_simple_scopes():
    names = restoration.node_imports(
        {
            "cli/a.test.js": b"const t = require('node:test')",
            "page/card.test.ts": b"import {test} from 'vitest'",
            "tools/b.test.mjs": b'import { test } from "node:test";',
            "other.test.js": b'// require("node:test")',
        }
    )
    assert names == ["cli/a.test.js", "tools/b.test.mjs"]
    assert restoration.js_unit({"test:unit": "vitest --dir ./src"}) == (
        "vitest",
        ["--dir", "./src"],
    )
    for line in (
        "vitest --dir ../src",
        "vitest --dir /src",
        "vitest --dir -other",
        "vitest --dir ./src && build",
    ):
        assert restoration.js_unit({"test:unit": line}) is None


def test_fixture_opaque_only_public_verified_blob(tmp_path):
    name = "demo/data/item.zip"
    file = tmp_path / name
    file.parent.mkdir(parents=True)
    data = b"PK\x03\x04opaque"
    file.write_bytes(data)
    files = {"demo/core/demo_test.go": b'f,err:=zip.OpenReader("../data/item.zip")'}
    h = lambda b: hashlib.sha1(
        b"blob " + str(len(b)).encode() + b"\0" + b, usedforsecurity=False
    ).hexdigest()
    raw = "".join(
        "100644 blob " + h(value) + "\t" + k + "\0"
        for k, value in {**files, name: data}.items()
    )
    private = files.copy()
    assert not restoration.inventory(tmp_path, raw, private, False)["fixtures"]
    assert name not in private
    records = restoration.inventory(tmp_path, raw, files, True)
    assert (
        records["fixtures"][0]["referenced_by"] == ["demo/core/demo_test.go"]
        and files[name] == data
    )
    assert not restoration.archive_references(
        {
            "demo.go": b'os.Open("input.zip")',
            "demo_test.go": b'// os.ReadFile("test.zip")\nzip.OpenReader("../../secret.zip")',
        }
    )
    file.write_bytes(data + b"+")
    files.pop(name)
    with pytest.raises(ValueError):
        restoration.inventory(tmp_path, raw, files, True)


@pytest.mark.parametrize("oom", [0, 1])
def test_exit_137_has_independent_cgroup_evidence(oom, review):
    r = obs.compare({"oom_kill": 2}, {"oom_kill": 2 + oom})
    exc = obs.SuiteInterrupted(137, r, 31)
    assert ("内存耗尽" in str(exc)) == bool(oom)
    task = dict(
        id="native-v",
        state="blocked",
        interruption="process_killed",
        termination=exc.evidence,
    )
    review["verify_build_transfer"]([task], {}, None)
    r["oom_kill_delta"] += 1
    with pytest.raises(ValueError):
        review["verify_build_transfer"]([task], {}, None)
