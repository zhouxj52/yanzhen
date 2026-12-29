"""Independent Vite receipt replay. All workdirs, services and receipts are synthetic."""

import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

import pytest


REVIEW = runpy.run_path(
    str(
        Path(__file__).resolve().parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
)
check = REVIEW["verify_laravel_vite"]
digest = REVIEW["digest"]
NODE = "sha256:" + "1" * 64
PHP = "sha256:" + "2" * 64
WORKSPACE = "client/app"


def sha(value):
    return hashlib.sha256(value).hexdigest()


def put(root, path, data):
    target = root / path
    target.parent.mkdir(exist_ok=True, parents=True)
    target.write_text(data if isinstance(data, str) else json.dumps(data))


def rebind(case, *, files=True):
    case.ref["build"] = digest(case.row)
    if files:
        case.ref["readback_sha256"] = digest(case.row.get("files", []))
        case.ref["count"] = len(case.row.get("files", []))
    case.trial["services"] = digest(case.env["services"])


def sample(root, work=WORKSPACE, inferred=False):
    pkg = str(Path(work) / "package.json")
    config = str(Path(work) / "vite.config.ts")
    runner = "npm-build" if work == "." else "npm-build-" + sha(pkg.encode())[:12]
    scripts = {"build": "npm run prod", "prod": "vite build"}
    child = {
        "name": "app",
        "scripts": scripts,
        "devDependencies": {"vite": "^8", "laravel-vite-plugin": "^3"},
    }
    table = {
        "node_modules/vite": {"version": "8.0.0"},
        "node_modules/laravel-vite-plugin": {"version": "3.0.0"},
    }
    if work == ".":
        table[""] = child
        settings = """import app from "laravel-vite-plugin";
            export default {plugins:[app(['src/home.js', 'src/main.css'])]};"""
    else:
        table[""] = {"workspaces": {"packages": ["client/*"]}}
        put(root, "package.json", table[""])
        table[work] = child.copy()
        if inferred:
            del table[work]["name"]
        table["node_modules/app"] = {"link": True, "resolved": work}
        settings = """import {defineConfig} from 'vite';
        import app from 'laravel-vite-plugin';
        export default defineConfig(({ command }) => {
          const url = 'https://example.invalid/unused';
          return {
            plugins: [app({
              input: ['src/home.js', /* only real inputs */ 'src/main.css',],
              // publicDirectory: 'demo',
              buildDirectory: '../../../public/build', refresh: true
            }), otherPlugin()],
            server: { https: false }
          }
        });"""
    put(root, pkg, child)
    put(root, "package-lock.json", {"lockfileVersion": 3, "packages": table})
    put(root, config, settings)
    inputs = ["src/home.js", "src/main.css"]
    for path in inputs:
        put(root, Path(work) / path, "source")
    sources = {
        path: sha((root / path).read_bytes())
        for path in {
            "package-lock.json",
            "package.json",
            pkg,
            config,
            *(str(Path(work) / name) for name in inputs),
        }
    }
    spec = dict(
        protocol="laravel-vite/v1",
        workdir=work,
        runner=runner,
        output="public/build",
        inputs=inputs,
        config=config,
        sources=sources,
        manifest="public/build/manifest.json",
    )
    files = [
        dict(path="public/build/" + name, sha256=sha(name.encode()), size=len(name))
        for name in ["assets/app.js", "assets/style.css", "manifest.json"]
    ]
    entries = {
        "src/home.js": dict(file="assets/app.js", css=["assets/style.css"]),
        "src/main.css": dict(file="assets/style.css", css=[]),
    }
    row = dict(
        workdir=work,
        image=NODE,
        output="public/build",
        command=["npm", "--offline", "--no-audit", "run", "build"],
        state="ready",
        phase="delivered",
        laravel_vite=spec,
        files=files,
        entries=entries,
        preparation=[],
        exit_code=0,
        output_sha256=sha(b"build"),
        build_progress=dict(
            elapsed_ms=500, pressure_full_ms=0, renewals=0, files_observed=0, phases=[]
        ),
    )
    deps = [
        dict(
            source="cached",
            stack="js",
            image=NODE,
            files=sorted({"package.json", "package-lock.json", pkg}),
        )
    ]
    if inferred:
        deps.append(
            dict(
                source="npm-verified-root",
                stack="js",
                image=NODE,
                ci_scripts="disabled",
                package_sha256=sources["package.json"],
                lock_sha256=sources["package-lock.json"],
                member_sha256={pkg: sources[pkg]},
                members=[
                    dict(
                        path=work,
                        name="app",
                        inferred_name=True,
                        inactive_member_overrides=0,
                    )
                ],
            )
        )
    ref = dict(manifest_sha256=files[-1]["sha256"])
    service = dict(
        name="application",
        image=PHP,
        container="a" * 64,
        port=8080,
        entry="public/index.php",
        source_readonly=True,
        laravel_vite=ref,
        stages=["install", "migrate", "serve"],
    )
    data = {
        "composer.json": {"require": {"laravel/framework": "^11"}},
        "composer.lock": {"packages": [{"name": "laravel/framework"}]},
        "public/index.php": "<?php",
        "artisan": "<?php",
        "bootstrap/app.php": "<?php",
        ".env.example": "APP_KEY=",
        "config/database.php": "<?php",
        "database/migrations/01.php": "<?php",
    }
    for file, text in data.items():
        put(root, file, text)
    hashes = {path: sha((root / path).read_bytes()) for path in data}
    profile = dict(
        kind="artisan_migrate",
        framework="laravel",
        entry="public/index.php",
        mode="isolated_new_database",
        database="sqlite",
        migrations=1,
        template=".env.example",
        source=digest(hashes),
    )
    trial = dict(dep_start=len(deps), dep_end=len(deps) + 1)
    deps.append(
        dict(
            source="composer-lock",
            stack="php",
            state="installed",
            image=PHP,
            scripts=False,
            plugins=False,
            dev=False,
            vendor="vendor",
            runtime_check="check-platform-reqs --no-dev",
            inputs={k: hashes[k] for k in ("composer.json", "composer.lock")},
        )
    )
    env = dict(
        environment="isolated",
        snapshot="3" * 64,
        services=[service],
        static_builds=[row],
        dependencies=deps,
        ready=dict(application="application", status=302, probe="/"),
        php_initialization=dict(
            profile=profile,
            state="service_responded",
            entry="artisan migrate --no-interaction",
        ),
        recovery=[
            dict(
                options=[profile], selection=dict(choice=1), trial=trial, state="ready"
            )
        ],
    )
    project = dict(
        workdirs={runner: work}, runners={runner: NODE}, source_sha256=env["snapshot"]
    )
    plan = dict(project=project, automation=dict(environment=env))
    case = SimpleNamespace(
        plan=plan,
        root=root,
        project=project,
        profile=profile,
        env=env,
        service=service,
        trial=trial,
        row=row,
        ref=ref,
        files=files,
        spec=spec,
        entries=entries,
        deps=deps,
        config=config,
        pkg=pkg,
    )
    rebind(case)
    return case


@pytest.mark.parametrize(
    ("work", "inferred"), [(".", False), (WORKSPACE, False), (WORKSPACE, True)]
)
def test_standalone_reviewer_and_full_review_hook(tmp_path, work, inferred):
    case = sample(tmp_path, work, inferred)
    for root in (None, tmp_path):
        check(case.plan, root)
        REVIEW["verify_time_install"](case.plan, root)
    case.ref["manifest_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        REVIEW["verify_time_install"](case.plan, tmp_path)


def test_older_unrelated_receipts_do_not_claim_vite():
    check({})
    check(
        {
            "automation": {
                "environment": {
                    "static_builds": [{"workdir": ".", "state": "ready"}],
                    "services": [{"name": "application"}],
                }
            }
        }
    )


def test_component_readback_cannot_replace_selected_workflow(tmp_path):
    case = sample(tmp_path)
    manifest = REVIEW["laravel_vite_files"](case.row)
    action = REVIEW["laravel_vite_service"](case.env, case.service, case.row, manifest)
    assert action == case.profile
    del case.env["recovery"]
    with pytest.raises(ValueError, match="恢复操作"):
        check(case.plan, tmp_path)


def test_deleting_both_markers_does_not_demote_a_new_receipt_to_legacy(tmp_path):
    case = sample(tmp_path)
    del case.row["laravel_vite"], case.service["laravel_vite"]
    case.trial["services"] = digest(case.env["services"])
    with pytest.raises(ValueError, match="协议"):
        check(case.plan, tmp_path)


@pytest.mark.parametrize("name", [".env", "bootstrap/cache/config.php"])
def test_no_override_of_existing_application_configuration(tmp_path, name):
    case = sample(tmp_path)
    put(tmp_path, name, "EXISTING")
    with pytest.raises(ValueError, match="配置不可信"):
        check(case.plan, tmp_path)


def test_rejects_malformed_input_without_an_uncaught_parser_error(tmp_path):
    case = sample(tmp_path)
    case.spec["config"] = None
    rebind(case)
    with pytest.raises(ValueError, match="结构无效"):
        check(case.plan)


@pytest.mark.parametrize("phase", ["prepare", "build"])
def test_conflicting_blocked_exit_status(tmp_path, phase):
    case = sample(tmp_path)
    case.row.update(state="blocked", phase=phase, error="ValueError")
    del case.row["files"], case.row["entries"], case.service["laravel_vite"]
    with pytest.raises(ValueError, match="退出记录"):
        check(case.plan)


@pytest.mark.parametrize("stage", ["prepare", "build", "transfer", "staged"])
def test_failure_or_unconfirmed_copy_never_bound_to_service(tmp_path, stage):
    c = sample(tmp_path)
    c.row.update(
        phase=stage,
        state="staged" if stage == "staged" else "blocked",
        error="ValueError",
    )
    if stage != "staged":
        del c.row["files"], c.row["entries"]
    if stage == "prepare":
        for key in ("exit_code", "output_sha256", "preparation", "build_progress"):
            del c.row[key]
        (tmp_path / "public/build").mkdir()
    if stage == "build":
        c.row["exit_code"] = 1
    del c.service["laravel_vite"]
    c.env["php_initialization"]["state"] = "unconfirmed"
    del c.env["ready"]
    check(c.plan, tmp_path)
    c.service["laravel_vite"] = c.ref
    rebind(c)
    with pytest.raises(ValueError):
        check(c.plan, tmp_path)


@pytest.mark.parametrize(
    "issue",
    [
        "bad-source",
        "bad-command",
        "foreign-image",
        "wrong-runner",
        "wrong-workdir",
        "changed-snapshot",
        "missing-package",
        "unconfirmed-build",
        "bad-exit",
        "bad-preparation",
        "other-preparation",
        "missing-progress",
        "wrong-progress",
        "build-digest",
        "staged",
        "bad-manifest",
        "missing-manifest",
        "duplicate-file",
        "empty-file",
        "boolean-size",
        "missing-css",
        "link",
        "php-output",
        "parent",
        "not-css",
        "unknown-input",
        "missing-entry",
        "missing-file-type",
        "bad-css-type",
        "dangling-entry",
        "bad-output",
        "extra-receipt",
        "foreign-service",
        "bad-readback",
        "bad-count",
        "service-missing",
        "no-build",
        "wrong-app",
        "writable",
        "different-entry",
        "unconfirmed-app",
        "wrong-migration",
        "wrong-install",
        "wrong-deps",
        "php-dev",
        "php-scripts",
        "bad-choice",
        "no-trial",
        "dead-service",
        "trial-failed",
        "early-recovery",
        "stale-measurement",
    ],
)
def test_recomputed_digests_cannot_promote_incomplete_or_unrelated_records(
    tmp_path, issue
):
    c = sample(tmp_path)
    file = c.files[0]
    page = c.entries["src/home.js"]
    if issue == "bad-source":
        del c.spec["sources"][c.config]
    elif issue == "bad-command":
        c.row["command"].remove("--offline")
    elif issue == "foreign-image":
        c.row["image"] = PHP
    elif issue == "wrong-runner":
        c.spec["runner"] = "npm-build"
    elif issue == "wrong-workdir":
        c.project["workdirs"][c.spec["runner"]] = "."
    elif issue == "changed-snapshot":
        c.env["snapshot"] = "f" * 64
    elif issue == "missing-package":
        c.deps[0]["files"].remove(c.pkg)
    elif issue == "unconfirmed-build":
        c.row["error"] = "RuntimeError"
    elif issue == "bad-exit":
        c.row["exit_code"] = False
    elif issue == "bad-preparation":
        c.row["preparation"] = [{"exit_code": 1}]
    elif issue == "other-preparation":
        c.row["preparation"] = [
            dict(
                exit_code=0,
                workdir=".",
                package_sha256="e" * 64,
                output_sha256="7" * 64,
            )
        ]
    elif issue == "missing-progress":
        c.row["build_progress"] = {}
    elif issue == "wrong-progress":
        c.row["build_progress"]["elapsed_ms"] = False
    elif issue == "build-digest":
        c.row["output_sha256"] = "0"
    elif issue == "staged":
        c.row["phase"] = "staged"
    elif issue == "bad-manifest":
        c.ref["manifest_sha256"] = "a" * 64
    elif issue == "missing-manifest":
        c.files.pop()
    elif issue == "duplicate-file":
        c.files.insert(0, file)
    elif issue == "empty-file":
        file["size"] = 0
    elif issue == "boolean-size":
        file["size"] = True
    elif issue == "missing-css":
        c.files.pop(1)
    elif issue == "link":
        file["link"] = "assets/script.js"
    elif issue == "php-output":
        c.files.append(dict(file, path="public/build/run.php"))
    elif issue == "parent":
        c.files.insert(0, dict(file, path="public/build/../script.js"))
    elif issue == "not-css":
        page["css"] = ["assets/app.js"]
    elif issue == "unknown-input":
        c.entries["src/fake.js"] = page
    elif issue == "missing-entry":
        c.entries.pop("src/main.css")
    elif issue == "missing-file-type":
        page["file"] = None
    elif issue == "bad-css-type":
        page["css"] = [None]
    elif issue == "dangling-entry":
        page["file"] = "assets/absent.js"
    elif issue == "bad-output":
        c.spec["output"] = "public/dist"
    elif issue == "extra-receipt":
        c.env["static_builds"].append(c.row)
    elif issue == "foreign-service":
        c.env["services"].append(dict(c.service, name="other"))
    elif issue == "service-missing":
        del c.service["laravel_vite"]
    elif issue == "no-build":
        c.env["static_builds"] = []
    elif issue == "wrong-app":
        c.service["name"] = "database"
    elif issue == "writable":
        c.service["source_readonly"] = False
    elif issue == "different-entry":
        c.service["entry"] = "index.php"
    elif issue == "unconfirmed-app":
        c.env["php_initialization"]["state"] = "unconfirmed"
    elif issue == "wrong-migration":
        c.profile["kind"] = "doctrine_migrate"
    elif issue == "wrong-install":
        c.deps[-1]["image"] = NODE
    elif issue == "wrong-deps":
        c.trial["dep_start"] = c.trial["dep_end"]
    elif issue == "php-dev":
        c.deps[-1]["dev"] = True
    elif issue == "php-scripts":
        c.deps[-1]["scripts"] = True
    elif issue == "bad-choice":
        c.env["recovery"][0]["selection"]["choice"] = 0
    elif issue == "no-trial":
        c.env["recovery"] = []
    elif issue == "dead-service":
        c.env["ready"]["status"] = 500
    elif issue == "trial-failed":
        c.env["recovery"][0]["state"] = "blocked"
    elif issue == "early-recovery":
        c.trial["dep_start"] = 0
    elif issue == "stale-measurement":
        file["size"] += 1
    rebind(c, files=issue != "stale-measurement")
    if issue == "bad-readback":
        c.ref["readback_sha256"] = "0" * 64
    if issue == "bad-count":
        c.ref["count"] += 1
    with pytest.raises(ValueError):
        check(c.plan)


@pytest.mark.parametrize(
    "issue",
    [
        "drift",
        "extra-config",
        "config-entry",
        "alias-cycle",
        "comment",
        "output",
        "plugin",
        "ambiguous",
        "root",
        "declaration",
        "duplicate",
        "foreign-link",
        "missing-lock",
        "second-lock",
        "hot",
        "prebuilt",
        "other-app",
        "migration",
        "decoy",
        "source-mismatch",
        "missing-record",
        "scripts",
        "inferred-name",
        "switch-member",
    ],
)
def test_verify_against_read_only_snapshot_even_with_rehashed_receipt(tmp_path, issue):
    special = issue in ("missing-record", "scripts", "inferred-name", "switch-member")
    c = sample(tmp_path, inferred=special)

    def alter(path, old, new):
        file = tmp_path / path
        text = file.read_text()
        assert old in text
        file.write_text(text.replace(old, new))
        c.spec["sources"][path] = sha(file.read_bytes())

    if issue == "drift":
        put(tmp_path, WORKSPACE + "/src/main.css", "changed")
    elif issue == "extra-config":
        put(tmp_path, WORKSPACE + "/vite.config.js", "export default {}")
    elif issue == "config-entry":
        alter(c.config, "src/home.js", "src/other.js")
    elif issue == "alias-cycle":
        alter(c.pkg, "vite build", "npm run build")
    elif issue == "comment":
        alter(c.config, "input:", "/* input: ['src/home.js', 'src/main.css'] */ other:")
    elif issue == "output":
        alter(c.config, "../../../public/build", "../dist")
    elif issue == "plugin":
        alter(c.config, "laravel-vite-plugin", "other-plugin")
    elif issue == "ambiguous":
        alter(c.config, "plugins:", "plugins: [], plugins:")
    elif issue == "root":
        alter(c.config, "plugins:", "root: 'other', plugins:")
    elif issue == "declaration":
        alter("package.json", "client/*", "other/*")
    elif issue == "duplicate":
        alter(c.pkg, '"name":', '"name":"app","name":')
    elif issue == "foreign-link":
        alter(
            "package-lock.json",
            '"resolved": "client/app"',
            '"resolved": "client/other"',
        )
    elif issue == "missing-lock":
        alter("package-lock.json", "node_modules/vite", "node_modules/other")
    elif issue == "second-lock":
        put(tmp_path, WORKSPACE + "/package-lock.json", {})
    elif issue == "hot":
        put(tmp_path, "public/hot", "dev")
    elif issue == "prebuilt":
        put(tmp_path, "public/build/site.js", "dev")
    elif issue == "other-app":
        put(tmp_path, "public/index.php", "changed")
    elif issue == "migration":
        put(tmp_path, "database/migrations/02.php", "changed")
    elif issue == "decoy":
        alter(
            c.config,
            "input:",
            "dummy: \"input: ['src/home.js', 'src/main.css']\", fallback:",
        )
    elif issue == "source-mismatch":
        c.profile["source"] = "0" * 64
    elif issue == "missing-record":
        c.deps[1]["source"] = "cached"
    elif issue == "scripts":
        c.deps[1]["ci_scripts"] = "enabled"
    elif issue == "inferred-name":
        c.deps[1]["members"][0]["inferred_name"] = False
    elif issue == "switch-member":
        c.deps[1]["member_sha256"][c.pkg] = "0" * 64
    rebind(c)
    with pytest.raises(ValueError):
        check(c.plan, tmp_path)
