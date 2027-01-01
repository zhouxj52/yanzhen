"""Cross-runtime environment recovery, scoped local addresses and immutable assets."""

import hashlib
import json
import runpy
from copy import deepcopy
from types import SimpleNamespace as NS
import pytest

from yanzhen.acceptanything import (
    assets,
    django_recovery,
    go_origin,
    pest,
    native_progress,
)


@pytest.fixture(scope="module")
def review():
    return runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


@pytest.mark.parametrize("provider", ["getenv", "viper"])
def test_recovery_needs_exact_source_diagnostic_and_lease(provider, tmp_path, review):
    source = tmp_path / "src"
    source.mkdir()
    decl = source / "app.go"
    key = "service.publicurl" if provider == "viper" else "site_url"
    code = (
        (
            'viper.SetEnvPrefix("Acme")\n'
            'viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))\n'
            "viper.AutomaticEnv()\n"
            'viper.Get("service.publicurl")\n'
        )
        if provider == "viper"
        else 'os.Getenv("SITE_URL")\n'
    )
    decl.write_text(code + f'log.Fatal("{key} must be set")\n')
    sb = NS(info={}, pending_overlay=None, root=source)
    assert go_origin.discovery(sb, source) is None
    sb.info["missing_origins"] = [key]
    binding = go_origin.discovery(sb, source)
    assert binding["variable"] == (
        "ACME_SERVICE_PUBLICURL" if provider == "viper" else "SITE_URL"
    )
    cmd = dict(
        kind="declared_listener", port=3017, module="src", gateway_origin=binding
    )
    mounts = []
    with pytest.raises(ValueError):
        go_origin.bind(sb, cmd, source, {binding["variable"]: "occupied"}, mounts)
    assert not mounts
    env = {}
    go_origin.bind(sb, cmd, source, env, mounts)
    assert env == {"YZ_PUBLIC_VAR": binding["variable"]} and mounts[-1].endswith(
        "readonly"
    )
    generator, folder, port = sb.pending_overlay
    issued = generator.render("", port, 41821)
    assert issued == "http://127.0.0.1:41821/\n"
    for invalid in (None, True, 0, 65536):
        with pytest.raises(ValueError):
            generator.render("", port, invalid)
    obs = dict(
        diagnostics=[
            dict(service="application", exceptions={"missing public origin: " + key: 1})
        ]
    )
    row = dict(state="ready", selection=dict(choice=1), options=[cmd], observed=obs)
    sb.info["gateway_origin"].update(
        state="issued", listener=port, lease_sha256=review["sha"](issued.encode())
    )
    sb.info.update(recovery=[row], ready={"status": 200})
    p = dict(
        automation=dict(environment=sb.info),
        target=dict(base_url=issued.rstrip()),
        project=dict(workdirs={"go-test": "src"}),
    )
    verify = review["verify_gateway_origin"]
    verify(p, tmp_path)
    for mutation in (
        "source",
        "lease",
        "replay",
        "diagnosis",
        "declaration",
        "parity",
        "mapping",
    ):
        bad = deepcopy(p)
        rec = bad["automation"]["environment"]
        action = rec["recovery"][0]["options"][0]["gateway_origin"]
        if mutation == "source":
            action.update(sha256="a" * 64)
        if mutation == "lease":
            bad["target"]["base_url"] = "http://127.0.0.1:41822/"
        if mutation == "replay":
            rec["recovery"].append(row)
        if mutation == "diagnosis":
            rec["recovery"][0]["observed"]["diagnostics"].clear()
        if mutation == "declaration":
            rec["missing_origins"].clear()
        if mutation == "parity":
            action.update(parity="verified")
        if mutation == "mapping":
            rec["gateway_origin"]["variable"] = action["variable"] = "UNRELATED_URL"
        with pytest.raises(ValueError):
            verify(bad, tmp_path)
    decl.write_text("// stale\n")
    with pytest.raises(ValueError):
        verify(p, tmp_path)
    assert not go_origin.discovery(sb, source)


def test_disabled_ambiguous_or_sample_settings_dont_create_bindings(tmp_path):
    sb = NS(info={"missing_origins": ["public_url", "baseurl"]})
    for k in ("public_url", "baseurl"):
        (tmp_path / (k + ".go")).write_text(
            'os.Getenv("' + k.upper() + '")\nlog.Fatal("' + k + ' is required")'
        )
    assert go_origin.discovery(sb, tmp_path) is None
    (tmp_path / "baseurl.go").rename(tmp_path / "baseurl_test.go")
    assert go_origin.discovery(sb, tmp_path)["key"] == "public_url"
    (tmp_path / "public_url.go").rename(tmp_path / "public_url_test.go")
    assert not go_origin.discovery(sb, tmp_path)


def test_frontend_handoff_rebuilds_only_measured_files_in_the_runner(tmp_path):
    service = tmp_path / "service"
    out = service / "app/dist"
    out.mkdir(parents=True)
    (out / "index.html").write_bytes(b"<p>Ready</p>")
    record = dict(
        path="index.html",
        size=12,
        sha256=hashlib.sha256((out / "index.html").read_bytes()).hexdigest(),
    )
    info = dict(
        embedded=dict(
            workdir="app", directory="app/dist", source="app/static.go", tag="ui"
        ),
        static_builds=[
            dict(
                state="ready",
                output="app/dist",
                workdir="app",
                exit_code=0,
                files=[record],
                output_sha256="0" * 64,
            )
        ],
    )
    for fault in (
        "none",
        "present",
        "missing",
        "wrong_hash",
        "wrong_file",
        "wrong_size",
        "wrong_path",
        "two_builds",
        "wrong_rule",
    ):
        dest = tmp_path / fault
        (dest / "app").mkdir(parents=True)
        (dest / "app/package.json").write_text('{"scripts":{"build":"vite build"}}')
        (dest / "app/static.go").write_text("//go:embed dist/*\n")
        current = deepcopy(info)
        f = current["static_builds"][0]["files"][0]
        if fault == "present":
            (dest / "app/dist").mkdir()
        if fault == "missing":
            current["static_builds"].clear()
        if fault == "wrong_hash":
            f["sha256"] = "1" * 64
        if fault == "wrong_file":
            f["path"] = "untested.html"
        if fault == "wrong_size":
            f["size"] = 100
        if fault == "wrong_path":
            f["path"] = "../index.html"
        if fault == "two_builds":
            current["static_builds"] *= 2
        if fault == "wrong_rule":
            (dest / "app/static.go").write_text("// not embedded\n")
        if fault == "none":
            receipt = assets.restore_embed(service, current, dest)
            assert (
                receipt["count"] == 1
                and (dest / "app/dist/index.html").read_bytes() == b"<p>Ready</p>"
            )
        else:
            with pytest.raises(ValueError):
                assets.restore_embed(service, current, dest)
    assert (out / "index.html").read_bytes() == b"<p>Ready</p>"


def test_layered_cache_location_requires_a_consumed_mapping_not_similar_names(tmp_path):
    declaration = tmp_path / "config.py"
    settings = """from config import make as setup
cfg, meta = setup()
loc=cfg.get("memory", "cache")
CACHES={"default":{"BACKEND":"django.core.cache.backends.redis.RedisCache","LOCATION":loc}}
"""
    body = """raise RuntimeError("must never import settings")
TABLE={"memory":{"cache":{"env":os.getenv("PORTAL_REDIS_URL")},"other":{"env":os.getenv("NO_REDIS")}}}
OTHER={"memory":{"cache":{"env":os.getenv("UNUSED_REDIS")}}}
def bind(layer):
    return TABLE
def make():
    return bind("env"), {}
"""

    def result(text=settings):
        return django_recovery.cache_variables(tmp_path, "app.settings", text.encode())

    declaration.write_text(body)
    assert result() == {"PORTAL_REDIS_URL"}
    assert not result(settings.replace("loc=cfg.get", "loc=other.get"))
    assert not result(
        settings.replace("django.core.cache.backends.redis.RedisCache", "unverified")
    )
    for edit in [
        body.replace('bind("env")', 'bind("other")'),
        body.replace("return TABLE", "return TABLE, OTHER"),
        body.replace("PORTAL_REDIS_URL", "PRIVATE_OTHER"),
        body.replace("os.getenv", "read_var"),
    ]:
        declaration.write_text(edit)
        assert not result()


def test_pest_job_does_not_copy_unrelated_ci_steps(tmp_path):
    directory = tmp_path / ".github/workflows"
    directory.mkdir(parents=True)
    job = directory / "tests.yaml"
    steps = [
        dict(
            run="php artisan migrate --force\nphp artisan passport:keys",
            env=dict(DB_CONNECTION="mysql"),
        ),
        dict(run="php artisan test --parallel", env=dict(DB_CONNECTION="mysql")),
    ]

    def selected(rows):
        job.write_text(json.dumps(dict(jobs=dict(verify=dict(steps=rows)))))
        return pest.select(tmp_path, "mysql", {"laravel/passport"})

    selection = selected(steps)
    assert selection["mode"] == "serial" and selection["parity"] == "unverified"
    assert (
        selection["passport"] == "keys"
        and selection["source"] == ".github/workflows/tests.yaml"
    )
    for wrong in [
        steps * 2,
        list(reversed(steps)),
        [steps[0], dict(steps[1], run="php artisan test --filter single")],
        [dict(steps[0], run="php artisan migrate\nother-command"), steps[1]],
        [steps[0], dict(steps[1], env={"DB_CONNECTION": "pgsql"})],
        [steps[0], dict(steps[1], **{"if": "optional"})],
    ]:
        assert selected(wrong) is None


def test_plugin_index_requires_unambiguous_locked_classes():
    plugin = r"Pest\Plugins\Example"
    packages = [
        dict(
            name="pestphp/pest",
            version="v3.1.1",
            extra=dict(pest=dict(plugins=[plugin])),
        ),
        dict(name="pestphp/pest-plugin", version="v3.1.2"),
    ]
    assert pest.plugins(dict(packages=[], **{"packages-dev": packages}), {}) == [plugin]
    for cls in (plugin, "name", "/tmp/class", "unknown::class", 1):
        assert not pest.plugins(
            dict(packages=packages), dict(extra=dict(pest=dict(plugins=[cls])))
        )
    packages[0]["version"] = "4.0.0"
    assert not pest.plugins(dict(packages=packages), {})


@pytest.mark.parametrize(
    "data,expected",
    [(b"28\n", 28), (b"0", 0), (b"28\n9", None), (b"--", None), (b"8" * 22, None)],
)
def test_runner_accepts_only_one_counter_not_log_text(monkeypatch, data, expected):
    monkeypatch.setattr(
        native_progress, "docker", lambda *args, **kw: NS(returncode=0, stdout=data)
    )
    assert native_progress.completed("private") == expected


def test_idle_clock_renews_on_completion_not_duplicate_events(monkeypatch):
    def wait(timeout):
        raise native_progress.subprocess.TimeoutExpired("docker", timeout)

    proc = NS(wait=wait)
    now = iter([0, 30, 60, 90, 120, 150])
    data = iter([3, 4, 4, 4, 4])
    monkeypatch.setattr(native_progress, "time", NS(monotonic=lambda: next(now)))
    monkeypatch.setattr(native_progress, "completed", lambda name: next(data))
    with pytest.raises(native_progress.subprocess.TimeoutExpired) as e:
        native_progress.supervise(proc, "private", idle=60)
    assert e.value.completed_tests == 4 and e.value.elapsed == 120
