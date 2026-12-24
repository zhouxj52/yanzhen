"""Exercise workspace resolution without executing any JS or fetching packages."""

import hashlib
import base64
import json
import pytest
from yanzhen.acceptanything import npm_workspace, assets, sandbox, runtime


def fixture(root, pattern="app/*"):
    spec = {"name": "sample", "workspaces": [pattern]}
    files = {
        "": spec,
        "app/web": {"name": "@site/web", "scripts": {"build": "tsc && vite build"}},
        "app/service": {
            "name": "service",
            "scripts": {"start": "node main.js", "test": "jest"},
        },
    }
    for key, content in files.items():
        (root / key).mkdir(parents=True, exist_ok=True)
        (root / key / "package.json").write_text(json.dumps(content))
    data = {
        "lockfileVersion": 3,
        "packages": {
            **files,
            "node_modules/@site/web": {"link": True, "resolved": "app/web"},
            "node_modules/service": {"link": True, "resolved": "app/service"},
            "app/web/node_modules/foo": {
                "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
                "integrity": "sha512-"
                + base64.b64encode(hashlib.sha512(b"x").digest()).decode(),
            },
        },
    }
    (root / "package-lock.json").write_text(json.dumps(data))
    return data


def details(root):
    return sandbox.dependency_files(root, "js")


def test_recognize_child(tmp_path):
    fixture(tmp_path)
    assert npm_workspace.declares(tmp_path, "app/web")
    assert not npm_workspace.declares(tmp_path, "other/web")
    blob, files = details(tmp_path)
    assert set(files) == {
        "app/web/package.json",
        "app/service/package.json",
        "package-lock.json",
        "package.json",
    }
    assert assets.build_command(tmp_path, "app/web")[0] == "npm"
    assert 'cmp "/deps/app/web/package.json"' in npm_workspace.mount_script(files)
    assert not list(tmp_path.rglob("node_modules"))
    (tmp_path / "app/web/package.json").write_text('{"name":"@site/web"}')
    assert blob != details(tmp_path)[0]


@pytest.mark.parametrize(
    "fault",
    [
        "extraneous",
        "alias",
        "escape",
        "absolute",
        "bad_import",
        "missing_link",
        "duplicate",
        "nested",
        "registry",
        "short",
        "local",
        "glob",
        "symlink",
        "ambiguous",
    ],
)
def test_invalid_workspace(tmp_path, fault):
    d = fixture(tmp_path)
    t = d["packages"]
    pkg = tmp_path / "app/web/package.json"
    nested = t["app/web/node_modules/foo"]
    if fault == "alias":
        t["node_modules/service"]["resolved"] = "app/web"
    if fault == "escape":
        t["node_modules/service"]["resolved"] = "../other"
    if fault == "absolute":
        t["node_modules/service"]["resolved"] = "/host"
    if fault == "bad_import":
        t["app/web"]["dependencies"] = {"new": "2.0"}
    if fault == "extraneous":
        t["other"] = {"name": "other"}
    if fault == "missing_link":
        del t["node_modules/service"]
    if fault == "duplicate":
        pkg.write_text('{"name":"@site/web","name":"@site/web"}')
    if fault == "nested":
        (pkg.parent / "package-lock.json").write_text("{}")
    if fault == "registry":
        nested["resolved"] = "https://example.org/pkg.tgz"
    if fault == "short":
        nested["integrity"] = "sha512-c29tZQ=="
    if fault == "local":
        t["app/web"]["dependencies"] = {"other": "file:../../other"}
        pkg.write_text(json.dumps(t["app/web"]))
    if fault == "glob":
        (tmp_path / "app/extra").mkdir()
        (tmp_path / "app/extra/package.json").write_text("{}")
    if fault == "symlink":
        pkg.rename(tmp_path / "file")
        pkg.symlink_to(tmp_path / "file")
    if fault == "ambiguous":
        (tmp_path / "pnpm-workspace.yaml").touch()
    (tmp_path / "package-lock.json").write_text(json.dumps(d))
    with pytest.raises(ValueError):
        details(tmp_path)


@pytest.mark.parametrize(
    "source,expected",
    [
        ("const LISTEN=9012;server.listen(LISTEN);", 9012),
        ("app.listen(4012,fn)", 4012),
        ("server.listen(80)", None),
        ("const A=5001+2;app.listen(A)", None),
        ("const A=5001;app.listen(A+2)", None),
        ("let A=5001;app.listen(A)", None),
        ("app.listen(5000);app.listen(5001)", None),
        ("const x='app.listen(4444)'", None),
        ("/* app.listen(3333) */", None),
        ("// app.listen(3001)\napp.listen(76543)", None),
        ("const A=5001;app.listen(A);const B='app.listen(8080)'", 5001),
    ],
)
def test_only_literal_port(source, expected):
    assert runtime.node_literal_port(source) == expected


def test_assets_boundary(tmp_path):
    fixture(tmp_path)
    _, files = details(tmp_path)
    entry = tmp_path / "app/service/main.js"
    entry.write_text(
        'const dir = join(__dirname, "../web/dist");app.use(express.static(dir));app.listen(9998);'
    )
    assert npm_workspace.web_output(tmp_path, entry, files) == "app/web"
    assert runtime.node_entry(
        entry.parent, json.loads((entry.parent / "package.json").read_text())
    ) == ("main.js", "", [])
    for val in [
        'const dir=join(__dirname,"../web/dist");',
        'const dir=join(__dirname,"../../../other");app.use(express.static(dir));',
        'const dir=join(__dirname,"../web/dist");app.use(express.static(other));',
    ]:
        entry.write_text(val)
        assert not npm_workspace.web_output(tmp_path, entry, files)


def test_real_parent_path_is_not_member_symlink(tmp_path):
    fixture(tmp_path / "workspace")
    via = tmp_path / "alias"
    via.symlink_to(tmp_path / "workspace", target_is_directory=True)
    assert details(via) == details(tmp_path / "workspace")
    folder = via / "app"
    folder.rename(via / "other")
    folder.symlink_to(via / "other", target_is_directory=True)
    with pytest.raises(ValueError):
        details(via)


@pytest.mark.parametrize(
    "problem",
    [
        "",
        "wrong",
        "stage",
        "ambiguous",
        "shell",
        "conflict",
        "missing",
        "other",
        "custom",
        "init",
    ],
)
def test_build_context_requires_command_and_copy(tmp_path, problem):
    fixture(tmp_path)
    main = tmp_path / "app/service/main.js"
    main.write_text("const PORT=8771; app.listen(PORT);")
    image = tmp_path / "Dockerfile"
    final = 'COPY app/service/package.json ./\nCOPY app/service/main.js ./main.js\nCMD ["node","main.js"]\n'
    service = {"build": {"context": "."}}
    if problem == "wrong":
        final = final.replace("app/service/package", "app/web/package")
    if problem == "stage":
        final = final.replace("CMD", "FROM node\nCMD")
    if problem == "ambiguous":
        final += "COPY app/web/package.json ./\n"
    if problem == "shell":
        final = final.replace('["node","main.js"]', "node main.js")
    if problem == "conflict":
        service["command"] = "node other.js"
    if problem == "missing":
        final = final.replace("app/service/main.js", "main.js")
    if problem == "other":
        final = final.replace('"main.js"', '"test.js"')
    if problem == "custom":
        service["build"]["dockerfile"] = "../Dockerfile"
    if problem == "init":
        final += 'ENTRYPOINT ["npm"]\n'
    image.write_text("FROM x AS earlier\nCMD sh\nFROM node\n" + final)
    assert npm_workspace.container_member(tmp_path, service) == (
        None if problem else "app/service"
    )


def test_member_build_resources(tmp_path):
    fixture(tmp_path)
    assert assets.member_build(tmp_path, "app/web")
    assert not assets.member_build(tmp_path, ".")
    assert not assets.member_build(tmp_path, "unrelated")
    assert not any("NODE_OPTIONS" in i for i in assets.build_env())
    assert any("NODE_OPTIONS" in i for i in assets.build_env(workspace_copy=True))
