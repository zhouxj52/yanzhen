"""Only synthetic declarations, TAR files, launch arguments and offline receipts."""

import io
import json
import runpy
import tarfile
from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace as NS

import pytest

from yanzhen.acceptanything import (
    assets,
    build_cache,
    build_steps,
    sandbox,
    service_profiles,
)
from yanzhen.acceptanything import go_web_assets as web
from yanzhen.verifyagent.schema import digest

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
IMAGE = "sha256:" + "7" * 64
GO_IMAGE = "sha256:" + "c" * 64


def put(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def project(root):
    put(root / "go.mod", "module example.net/journal\n\ngo 1.22\n")
    put(root / "go.sum", "")
    put(
        root / "main.go",
        'package main\nimport (\n"example.net/journal/client"\n"fmt"\n)\n'
        "func main() { fmt.Println(client.Bundled()) }\n",
    )
    put(
        root / "client" / "pages.go",
        '//go:build packaged\n\npackage client\nimport "embed"\n'
        "//go:embed .vite/manifest.json chunks/*.js chunks/*.css\nvar Browser embed.FS\n"
        'func Bundled() bool { _,err := Browser.ReadFile(".vite/manifest.json"); return err == nil }\n',
    )
    put(
        root / "client" / "local.go",
        '//go:build !packaged\n\npackage client\nimport "os"\n'
        'var Browser = os.DirFS(".")\nfunc Bundled() bool { return false }\n',
    )
    put(
        root / "Makefile",
        'package:\n\tgo build -tags packaged -ldflags "-X $(PREFIX).Version=$(VALUE)" -o service .\n',
    )
    put(
        root / "package.json",
        json.dumps(
            {
                "devDependencies": {"vite": "^6"},
                "scripts": {
                    "build": "node_modules/.bin/vite -c client/vite.config.js build"
                },
            }
        ),
    )
    put(root / "package-lock.json", '{"lockfileVersion":3}\n')
    put(root / "docs" / "package.json", '{"scripts":{"build":"vitepress build"}}')
    put(root / "docs" / "package-lock.json", "{}")
    put(
        root / "client" / "vite.config.js",
        """import { resolve } from 'node:path'
export default defineConfig({
  root: './client', // fixed paths, no execution
  plugins: [somePlugin()],
  build: { manifest: true, outDir: '', assetsDir:'chunks',
     rollupOptions:{ input: ['src/start.ts', 'src/theme.ts',]
      .map(name => resolve(import.meta.dirname, name)) }
  }
})""",
    )
    put(root / "client" / "src" / "start.ts", 'import "./theme";')
    put(root / "client" / "src" / "theme.ts", 'import "./palette.css";')
    put(root / "client" / "src" / "palette.css", "body{color:#ffe}")
    put(
        root / "Dockerfile",
        "FROM golang AS base\nENV CGO_ENABLED=0\nEXPOSE 5555\n"
        "FROM alpine\nRUN apk update && \\\n  apk add --no-cache \\\n  git \\\n  curl\n"
        "EXPOSE 2600 8031 9010\nHEALTHCHECK --interval=30s \\\n"
        " CMD curl -f http://localhost:\x24{API_PORT:-8031}/ping || exit 1\n",
    )
    return NS(
        root=root,
        networks=["isolated"],
        info={"services": [], "dependencies": []},
        services={},
        project={
            "workdirs": {"npm-build-docs": "docs", "npm-build": ".", "go-test": "."},
            "runners": {
                "npm-build-docs": None,
                "npm-build": IMAGE,
                "go-test": GO_IMAGE,
            },
            "provenance": {},
        },
        issues=[],
        pending_overlay=None,
        fixture=None,
    )


def source(sb):
    return web.declare(sb.root, sb.root, "./.", sb.project["workdirs"])


def output():
    meta = {
        "src/start.ts": {
            "src": "src/start.ts",
            "file": "chunks/home-Q.js",
            "isEntry": True,
            "imports": ["shared"],
            "css": ["chunks/home-M.css"],
        },
        "src/theme.ts": {
            "src": "src/theme.ts",
            "file": "chunks/theme.js",
            "isEntry": True,
            "dynamicImports": ["shared"],
        },
        "shared": {"file": "chunks/shared.js"},
    }
    files = {
        "chunks/home-Q.js": b'import "./shared.js";',
        "chunks/shared.js": b"const k=0;",
        "chunks/home-M.css": b"body{color:#ffe}",
        "chunks/theme.js": b"export { };",
    }
    return meta, files


def bundle(meta, files):
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as z:
        rows = (
            {web.MANIFEST: json.dumps(meta).encode()} if meta is not None else {}
        ) | files
        for path, data in rows.items():
            item = tarfile.TarInfo(path)
            if data is None:
                item.type = tarfile.SYMTYPE
                item.linkname = "chunks/shared.js"
                z.addfile(item)
            else:
                item.size = len(data)
                z.addfile(item, io.BytesIO(data))
    return tar.getvalue()


def build_spy(monkeypatch, code=0):
    ops = []

    def execute(*args, **kw):
        ops.append(args)
        assert "tar" in args or "builder" in args
        return NS(
            returncode=code, stdout=b"log" if "builder" in args else bundle(*output())
        )

    monkeypatch.setattr(build_cache, "prepare", lambda *_: nullcontext((None, None)))
    monkeypatch.setattr(assets, "workspace", lambda *a, **kw: nullcontext("isolated"))
    monkeypatch.setattr(assets, "mount_modules", lambda *a, **kw: None)
    monkeypatch.setattr(build_steps, "prepare", lambda *a: [])
    monkeypatch.setattr(assets, "docker", execute)
    return ops


def launch(sb):
    def start(name, image, args, **kw):
        sb.info["services"].append(
            {"name": name, "image": image, "source_readonly": kw["source"]}
        )
        sb.arguments = args
        sb.environment = kw["env"]

    sb.start = start
    option = service_profiles.choices(sb)[0]
    sandbox.Sandbox.go(sb, "application", sb.root, GO_IMAGE, trial=option)
    return sb.info["services"][-1]


def test_go_selects_only_matching_locked_build_and_listener(tmp_path, monkeypatch):
    sb = project(tmp_path)
    ops = build_spy(monkeypatch)
    put(tmp_path / "README.md", "web inspector at http://localhost:2600/path")
    put(
        tmp_path / "go.mod",
        "module example.net/journal\nrequire github.com/mattn/go-sqlite3 v1.4.1\n",
    )
    choices = service_profiles.choices(sb)
    assert [o["port"] for o in choices] == [8031, 2600, 9010]
    assert choices[0]["declarations"]["tools"] == ["git"]
    assert choices[0]["declarations"]["cgo"] is False
    assert source(sb)["inputs"] == ["src/start.ts", "src/theme.ts"]
    assert source(sb)["runner"] == "npm-build"
    assert all(not f.startswith("docs/") for f in source(sb)["sources"])
    untouched = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    app = launch(sb)
    assert app["go_vite"]["tag"] == "packaged"
    assert app["go_vite"]["build"] == digest(sb.info["static_builds"][0])
    assert "go list -mod=readonly -deps -tags packaged" in sb.arguments[1]
    assert app["go_vite"]["expected_embed_sha256"] in sb.arguments[1]
    assert "go build -v -tags packaged " in sb.arguments[1]
    assert "go_vite" not in sb.info and "embedded" not in sb.info
    assert sb.environment["CGO_ENABLED"] == "0"
    assert app["port"] == 8031 and sb.primary == ("application", 8031)
    assert len(ops) == 2 and ops[-1][-3:] == (
        "/tmp/project/client",
        ".vite/manifest.json",
        "chunks",
    )
    assert ops[0][-5:] == ("npm", "--offline", "--no-audit", "run", "build")
    assert (tmp_path / "client" / "chunks" / "theme.js").read_bytes() == b"export { };"
    assert all(p.read_bytes() == content for p, content in untouched.items())
    assert web.supply(sb, tmp_path, "./.") == app["go_vite"] and len(ops) == 2
    (tmp_path / "client" / "chunks" / "theme.js").write_bytes(b"changed")
    with pytest.raises(ValueError, match="回执"):
        web.supply(sb, tmp_path, "./.")


@pytest.mark.parametrize(
    "problem",
    [
        "missing-manifest",
        "entry-missing",
        "import-missing",
        "missing-file",
        "escape",
        "duplicate",
        "wrong-type",
        "pattern",
        "extra",
        "symlink",
        "manifest-empty",
        "asset-missing",
    ],
)
def test_delivery_checks_every_manifest_link_and_embed_glob(tmp_path, problem):
    sb = project(tmp_path)
    plan = source(sb)
    meta, files = output()
    if problem == "missing-manifest":
        meta = None
    elif problem == "entry-missing":
        meta.pop("src/theme.ts")
    elif problem == "import-missing":
        meta.pop("shared")
    elif problem == "missing-file":
        files.pop("chunks/theme.js")
    elif problem == "escape":
        files["../client/file.js"] = b"bad"
    elif problem == "duplicate":
        meta["alias"] = meta["src/theme.ts"]
    elif problem == "wrong-type":
        meta["src/start.ts"]["imports"] = "shared"
    elif problem == "pattern":
        del meta["src/start.ts"]["css"]
        files.pop("chunks/home-M.css")
    elif problem == "extra":
        files["other/forbidden.js"] = b"no"
    elif problem == "symlink":
        files["chunks/theme.js"] = None
    elif problem == "manifest-empty":
        meta = {}
    elif problem == "asset-missing":
        meta["shared"]["assets"] = ["chunks/icon.png"]
    with pytest.raises(ValueError):
        web.transfer(bundle(meta, files), tmp_path / "client", plan)
    assert not (tmp_path / "client" / "chunks").exists()
    assert not (tmp_path / "client" / ".vite").exists()


@pytest.mark.parametrize(
    "change",
    [
        "comment",
        "unrelated",
        "tag",
        "compound",
        "negated",
        "escape",
        "symlink",
        "no-lock",
        "missing-src",
        "dynamic",
        "missing-manifest",
        "commented-config",
    ],
)
def test_no_tag_by_name_or_partial_declaration(tmp_path, change):
    sb = project(tmp_path)
    config = tmp_path / "client" / "vite.config.js"
    make = tmp_path / "Makefile"
    source_file = tmp_path / "client" / "pages.go"
    if change == "comment":
        make.write_text("# go build -tags packaged .\n")
    elif change == "unrelated":
        make.write_text("another:\n\tgo build -tags packaged ./cmd/other\n")
    elif change == "tag":
        make.write_text("package:\n\tgo build -tags unrelated .\n")
    elif change == "compound":
        make.write_text("package:\n\tgo build -tags packaged . && echo nope\n")
    elif change == "negated":
        source_file.write_text(
            source_file.read_text().replace("build packaged", "build !packaged")
        )
    elif change == "escape":
        config.write_text(config.read_text().replace("./client", "../outside"))
    elif change == "symlink":
        config.rename(config.with_name("shadow.js"))
        config.symlink_to("shadow.js")
    elif change == "no-lock":
        (tmp_path / "package-lock.json").unlink()
    elif change == "missing-src":
        (tmp_path / "client" / "src" / "theme.ts").unlink()
    elif change == "dynamic":
        config.write_text(
            config.read_text().replace("outDir: ''", "outDir: process.env.OUT")
        )
    elif change == "missing-manifest":
        config.write_text(
            config.read_text().replace("manifest: true", "manifest: false")
        )
    elif change == "commented-config":
        config.write_text("// " + config.read_text().replace("\n", "\n// "))
    assert source(sb) is None


@pytest.mark.parametrize(
    "failure", ["no-image", "compile", "prior-files", "dangling-link"]
)
def test_failed_build_is_not_a_service_receipt_or_test_failure(
    tmp_path, monkeypatch, failure
):
    sb = project(tmp_path)
    ops = build_spy(monkeypatch, code=1)
    if failure == "no-image":
        sb.project["runners"]["npm-build"] = None
    if failure == "prior-files":
        put(tmp_path / "client" / "chunks" / "old.js", "original")
    if failure == "dangling-link":
        (tmp_path / "client" / ".vite").symlink_to("absent")
    app = launch(sb)
    assert "go_vite" not in app and "-tags" not in sb.arguments[1]
    assert "embedded" not in sb.info and sb.issues
    if failure != "no-image":
        [row] = sb.info["static_builds"]
        assert row["state"] == "blocked" and "files" not in row
        if failure == "compile":
            assert (
                row["exit_code"] == 1
                and row["output_sha256"] == sha256(b"log").hexdigest()
            )
    if failure == "prior-files":
        assert (tmp_path / "client" / "chunks" / "old.js").read_text() == "original"
    assert len(ops) == (1 if failure == "compile" else 0)


@pytest.mark.parametrize(
    "bad",
    [
        "EXPOSE 7401",
        "HEALTHCHECK CMD curl http://remote.example:7401",
        "HEALTHCHECK CMD curl http://localhost:7401\nHEALTHCHECK NONE",
        "ENV WEB_PORT=7611\nHEALTHCHECK CMD curl http://localhost:\x24{WEB_PORT:-7401}",
        "HEALTHCHECK CMD curl http://localhost:74011",
        "HEALTHCHECK CMD curl http://localhost:9111",
        "HEALTHCHECK CMD curl http://localhost:7401\nFROM scratch",
    ],
)
def test_healthcheck_cannot_invent_or_override_a_listener(tmp_path, bad):
    put(tmp_path / "Dockerfile", "FROM alpine\nEXPOSE 7401\n" + bad + "\n")
    details = service_profiles.declarations(tmp_path, tmp_path, [7401])
    assert not details.get("healthcheck_ports")


def test_service_evidence_is_bound_to_a_unique_build(tmp_path, monkeypatch):
    sb = project(tmp_path)
    build_spy(monkeypatch)
    launch(sb)
    inputs = {"project": sb.project, "automation": {"environment": sb.info}}
    check = REVIEW["verify_go_vite"]
    check(inputs)
    check(inputs, tmp_path)
    for kind in (
        "tag",
        "files",
        "service",
        "image",
        "output",
        "missing",
        "exit",
        "glob",
        "entry",
        "runner",
    ):
        wrong = deepcopy(inputs)
        env = wrong["automation"]["environment"]
        row = env["static_builds"][0]
        app = env["services"][0]
        if kind == "tag":
            app["go_vite"]["tag"] = "bad"
        elif kind == "files":
            row["files"].pop()
        elif kind == "service":
            app["entry"] = "go build ./another"
        elif kind == "image":
            row["image"] = "sha256:" + "0" * 64
        elif kind == "output":
            row["output"] = "docs"
        elif kind == "missing":
            env["static_builds"] = []
        elif kind == "exit":
            row["exit_code"] = 1
        elif kind == "glob":
            row["go_vite"]["patterns"].append("chunks/*.png")
        elif kind == "entry":
            row["entries"].pop("src/theme.ts")
        else:
            row["go_vite"]["runner"] = "npm-build-docs"
        # Re-sign the modified build. Independent checks still have to reject it.
        app["go_vite"]["build"] = digest(row)
        with pytest.raises(ValueError):
            check(wrong, tmp_path)
    (tmp_path / "client" / "src" / "theme.ts").write_text("changed")
    with pytest.raises(ValueError):
        check(inputs, tmp_path)


def test_css_only_entry_needs_a_nonempty_stylesheet(tmp_path):
    sb = project(tmp_path)
    plan = source(sb)
    meta, files = output()
    files["chunks/theme.js"] = b""
    with pytest.raises(ValueError, match="空的前端产物"):
        web.transfer(bundle(meta, files), tmp_path / "client", plan)
    meta["src/theme.ts"]["css"] = ["chunks/home-M.css"]
    rows, entries = web.transfer(bundle(meta, files), tmp_path / "client", plan)
    assert entries["src/theme.ts"]["css"] == ["chunks/home-M.css"]
    assert len(rows) == 5


@pytest.mark.parametrize("field", ["css", "assets", "imports", "dynamicImports"])
def test_malformed_index_is_only_a_failed_build(tmp_path, field):
    sb = project(tmp_path)
    meta, files = output()
    meta["src/start.ts"][field] = 3
    with pytest.raises(ValueError):
        web.transfer(bundle(meta, files), tmp_path / "client", source(sb))
    assert not (tmp_path / "client" / ".vite").exists()


@pytest.mark.parametrize("field", ["tag", "output", "expected_embed_sha256"])
def test_service_binding_inputs_cannot_be_command_fragments(field):
    receipt = {
        "tag": "composite",
        "output": "client",
        "expected_embed_sha256": "0" * 64,
    }
    receipt[field] = "x ; echo should-not-run"
    with pytest.raises(ValueError):
        web.check_command(receipt)


def test_nested_module_with_an_object_of_sources(tmp_path):
    module = tmp_path / "api"
    project(module)
    put(
        module / "package.json",
        json.dumps(
            {
                "dependencies": {"vite": "^5"},
                "scripts": {"build": "vite build --config client/vite.config.js"},
            }
        ),
    )
    put(
        module / "client" / "vite.config.js",
        """export default {
      root: './client', build: { manifest:true, outDir:'.', assetsDir:'chunks',
         rolldownOptions:{ input:{ home:resolve(__dirname,'src/start.ts'), theme:'client/src/theme.ts' } }
      }
    }""",
    )
    spec = web.declare(
        tmp_path, module, "./.", {"npm-build-a1": "api", "npm-build-d": "api/docs"}
    )
    assert spec["source"] == "api/client/pages.go" and spec["module"] == "api"
    assert spec["inputs"] == ["src/start.ts", "src/theme.ts"]


def test_build_phase_failure_receipt_remains_reviewable(tmp_path, monkeypatch):
    sb = project(tmp_path)
    build_spy(monkeypatch, code=2)
    launch(sb)
    evidence = {"project": sb.project, "automation": {"environment": sb.info}}
    verify = REVIEW["verify_go_vite"]
    verify(evidence, tmp_path)
    row = sb.info["static_builds"][0]
    assert row["state"] == "blocked"
    sb.info["services"][0]["go_vite"] = {"build": digest(row), "tag": "packaged"}
    with pytest.raises(ValueError):
        verify(evidence, tmp_path)


def test_malformed_unrelated_package_cannot_break_web_service(tmp_path, monkeypatch):
    sb = project(tmp_path)
    sb.project["runners"]["npm-build-docs"] = IMAGE
    put(tmp_path / "docs/package.json", "{ not-json")
    build_spy(monkeypatch)
    assert launch(sb)["go_vite"]["tag"] == "packaged"


def test_ambiguous_binding_never_guesses_between_runners(tmp_path):
    sb = project(tmp_path)
    sb.project["workdirs"]["npm-build-other"] = "."
    assert source(sb) is None


def test_no_consumption_of_an_unrelated_embedded_module(tmp_path):
    module = tmp_path / "nested"
    sb = project(module)
    assert web.declare(module / "client", module, "./.", sb.project["workdirs"]) is None
    assert web.declare(tmp_path, module, "./../other", sb.project["workdirs"]) is None


def test_reuse_exact_terminal_image_without_second_tool_install(tmp_path, monkeypatch):
    from yanzhen.settings import ROOT

    sb = project(tmp_path)
    recipe = (ROOT / "scripts/fusion-runner/Dockerfile.go-tools").read_bytes()
    manifest = sha256(IMAGE.encode() + recipe).hexdigest()
    records = sb.info["dependencies"]
    records.extend(
        [
            {"stack": "go", "source": "built", "image": IMAGE, "manifest": "f" * 64},
            {
                "stack": "terminal",
                "source": "cached",
                "image": GO_IMAGE,
                "base": IMAGE,
                "files": ["Dockerfile.go-tools"],
                "manifest": manifest,
            },
        ]
    )
    terminal = records[-1]
    assert not service_profiles._terminal_supplies(terminal, records, ["sqlite"])
    assert not service_profiles._terminal_supplies(
        {**terminal, "manifest": "0" * 64}, records, ["git"]
    )
    assert not service_profiles._terminal_supplies(terminal, [terminal], ["git"])
    monkeypatch.setattr(
        service_profiles,
        "local",
        lambda tag: GO_IMAGE if tag == "yz-deps:terminal-" + manifest[:12] else None,
    )
    monkeypatch.setattr(
        service_profiles.subprocess,
        "run",
        lambda *a, **k: pytest.fail("no tool installation"),
    )
    spec = service_profiles.choices(sb)[0]
    assert (
        service_profiles.toolchain(GO_IMAGE, spec["declarations"], records) == GO_IMAGE
    )
    assert records[-1]["reuse"] == "terminal"
    assert service_profiles.choices(sb)[0] == spec
    services = sb.info["services"]
    services.append(
        {
            "name": "application",
            "source_readonly": True,
            "port": spec["port"],
            "image": GO_IMAGE,
        }
    )
    row = {
        "state": "ready",
        "trial": {
            "services": digest(services),
            "started": 1,
            "ended": 2,
            "duration_ms": 1,
            "dep_start": 2,
            "dep_end": 3,
        },
    }
    sb.info["listener_trial"] = {
        "plan": digest(spec),
        "image": GO_IMAGE,
        "entry": spec["entry"],
        "listener": {
            "source": "container_tcp",
            "service": "application",
            "declared_port": spec["port"],
            "scope": ["wildcard"],
        },
    }
    REVIEW["verify_recovery_trial"](sb.info, row, spec)
    records[-1]["terminal_manifest"] = "a" * 64
    with pytest.raises(ValueError, match="工具"):
        REVIEW["verify_recovery_trial"](sb.info, row, spec)


def test_live_go_application_cannot_drop_its_binding(tmp_path, monkeypatch):
    sb = project(tmp_path)
    build_spy(monkeypatch)
    app = launch(sb)
    sb.info["ready"] = True
    verify = REVIEW["verify_go_vite"]
    p = {"automation": {"environment": sb.info}, "project": sb.project}
    verify(p, tmp_path)
    del app["go_vite"]
    with pytest.raises(ValueError, match="缺少已交付"):
        verify(p, tmp_path)


def test_runtime_tools_do_not_use_comments_or_other_commands(tmp_path):
    put(
        tmp_path / "Dockerfile",
        "FROM alpine\n# apk add ffmpeg\nRUN echo apk add sqlite\n"
        "RUN apk add --no-cache git && echo bash\n",
    )
    assert service_profiles.declarations(tmp_path, tmp_path, [])["tools"] == ["git"]
