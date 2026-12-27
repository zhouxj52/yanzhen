"""Static declaration and hostile artifact tests, independent of the external registry."""

from copy import deepcopy
import hashlib
import io
import json
import runpy
import subprocess
import tarfile

import httpx
import pytest

from yanzhen.acceptanything import (
    assets,
    build_cache,
    build_progress,
    static_delivery,
    web_delivery,
)
from yanzhen.verifyagent import source_runner

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def put(root, path, value):
    file = root / path
    file.parent.mkdir(exist_ok=True, parents=True)
    file.write_text(value)
    return file


def archive(data):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for key, value in data.items():
            info = tarfile.TarInfo(key)
            info.size = len(value)
            tar.addfile(info, io.BytesIO(value))
    return buf.getvalue()


def declaration(root):
    config = put(
        root,
        "svc/site/settings.py",
        """from pathlib import Path
BASE_DIR=Path(__file__).resolve().parent.parent
TEMPLATES=[{'DIRS':[BASE_DIR/'ui'/'out']}]
STATICFILES_DIRS=[BASE_DIR/'ui'/'out'/'static']
STATIC_URL='/static/'
ROOT_URLCONF='site.urls'
""",
    )
    put(
        root,
        "svc/site/urls.py",
        "urlpatterns=[path('',TemplateView.as_view(template_name='index.html'))]",
    )
    recipe = put(
        root,
        "deploy/Containerfile",
        """FROM node:24 AS assets
COPY console/ /ui/
WORKDIR /ui
ENV PUBLIC_PATH=/static/js/
RUN npm ci && npm run build
FROM python:3.13
COPY . /site/
COPY --from=assets /ui/dist /site/svc/ui/out
""",
    )
    return config, recipe


def resolve(root, config):
    return web_delivery.declared(root, "console", root / "svc", config)


@pytest.mark.parametrize(
    "old,new",
    [
        ("COPY . /site/", "COPY ./svc/ /site/svc/"),
        ("assets /ui/dist", "assets /other/dist"),
        ("COPY console/", "COPY console-other/"),
        ("WORKDIR /ui", "WORKDIR /tmp"),
        ("ENV PUBLIC_PATH=/static/js/", "ENV PUBLIC_PATH=https://untrusted.example/"),
        ("ENV PUBLIC_PATH=/static/js/", "ENV SECRET=aaa PUBLIC_PATH=//remote"),
        (" /site/svc/ui/out", " /site/svc/../ui/out"),
        ("npm run build", "npm run something"),
        ("--from=assets", "--from=external"),
    ],
)
def test_only_declarative_transfer_between_bound_stages(tmp_path, old, new):
    config, file = declaration(tmp_path)
    assert resolve(tmp_path, config)["destination"] == "svc/ui/out"
    file.write_text(file.read_text().replace(old, new))
    assert not resolve(tmp_path, config)


def test_conflicting_destinations_and_shadowed_settings(tmp_path):
    config, file = declaration(tmp_path)
    other = put(tmp_path, "Dockerfile", file.read_text())
    assert not resolve(tmp_path, config)
    other.unlink()
    config.write_text(config.read_text() + "\nSTATIC_URL='https://example.org/static/'")
    assert not resolve(tmp_path, config)


def test_template_must_be_plain_immutable_generated_data(tmp_path):
    config, _ = declaration(tmp_path)
    row = resolve(tmp_path, config)
    dest = row["destination"]
    target = tmp_path / dest
    index = b'<script src="/static/js/app.js"></script>'
    files = {
        "index.html": index,
        "static/js/app.js": b"1",
        "backend.py": b"pass",
        "app/index.html": b"ignored",
        ".nojekyll": b"",
    }
    for invalid in (
        b"{% load content %}",
        b"{{ settings }}",
        b"{# not a static document #}",
    ):
        with pytest.raises(ValueError):
            assets.unpack(
                archive({**files, "index.html": invalid}), target, template=True
            )
        assert not target.exists()
    for name in ("../x", "static/../../x", "/app/server.js", ".git/config"):
        with pytest.raises(ValueError):
            assets.unpack(archive({**files, name: b"x"}), target, template=True)
    material = assets.unpack(archive(files), target, template=True)
    assert {x["path"] for x in material} == {"index.html", "static/js/app.js"}
    with pytest.raises(ValueError):
        assets.unpack(archive(files), target, template=True)
    for x in material:
        x["path"] = dest + "/" + x["path"]
    build = dict(
        state="ready",
        delivery=row,
        workdir="console",
        phase="delivered",
        exit_code=0,
        output=dest,
        files=material,
    )
    links = static_delivery.collect(tmp_path, build, "/static/", tmp_path / "edge")
    (entry,) = links
    assert entry["url"] == "/static/js/app.js" and entry["entry"] is True
    evidence = dict(
        static_builds=[build],
        services=[dict(name="application", staticfiles=True, source_readonly=True)],
        readiness_history=[{}],
        static_delivery=dict(
            state="matched",
            settings="svc/site/settings.py",
            prefix="/static/",
            settings_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
            document_sha256=hashlib.sha256(index).hexdigest(),
            files=links,
            observations=[
                dict(
                    url=entry["url"],
                    status=200,
                    mime="application/javascript",
                    size=1,
                    sha256=entry["sha256"],
                )
            ],
            page="/",
        ),
    )
    check = review["verify_delivery"]
    check(evidence)
    for change in [
        lambda e: e["static_delivery"].update(document_sha256="2" * 64),
        lambda e: e["static_delivery"]["observations"][0].update(status=404),
        lambda e: e["static_builds"][0]["delivery"].update(destination="../arbitrary"),
        lambda e: e["static_builds"][0]["delivery"]["env"].update(
            PUBLIC_PATH="https://test.net/"
        ),
        lambda e: e["static_builds"][0].update(exit_code=False),
        lambda e: e["static_builds"][0]["files"][1].update(
            path=dest + "/template.html"
        ),
    ]:
        bad = deepcopy(evidence)
        change(bad)
        with pytest.raises(ValueError):
            check(bad)
    (target / "static/js/app.js").write_bytes(b"2")
    with pytest.raises(ValueError):
        static_delivery.collect(tmp_path, build, "/static/", tmp_path / "edge-2")


def test_font_declaration_only_sends_known_public_names(tmp_path):
    put(
        tmp_path,
        "nuxt.config.js",
        """export default {ssr:false,buildModules:[
        ['@nuxtjs/google-fonts',{download:true,families:{'Open Sans':[300,400],Inter:true},display:'swap'}]
    ]}""",
    )
    tree, sha = build_cache.nuxt_config(tmp_path)
    request = build_cache.google_fonts(tree)
    public = json.dumps(
        {
            "familyMetadataList": [
                {"family": n, "isOpenSource": True} for n in ("Inter", "Open Sans")
            ]
        }
    )
    assert (
        build_cache.style_url(request, public)
        == build_cache.CSS + "family=Open+Sans:wght@300;400&family=Inter&display=swap"
    )
    for rejected in ("private", "https://example.com", "Inter&other", "../tmp/"):
        with pytest.raises(ValueError):
            build_cache.style_url(({rejected: [300]}, None), public)
    with build_cache.prepare(tmp_path, enabled=False) as (mount, row):
        assert not mount and not row
    for invalid in [
        "export default {...untrusted}",
        "export default foo()",
        "not valid javascript",
    ]:
        put(tmp_path, "nuxt.config.js", invalid)
        assert build_cache.nuxt_config(tmp_path) is None


def test_css_excludes_other_origins_and_executable_styles():
    def style(url):
        return ("@font-face{src:url(" + url + ")}").encode()

    url = "https://fonts.gstatic.com/s/any/v2/abCD_123-4.woff2"
    assert build_cache.font_urls(style(url) * 2) == [url]
    for alt in (
        "http://fonts.gstatic.com/s/a/b.woff2",
        "http://127.0.0.1/",
        url + "?x=1",
        url.replace("fonts.", "fonts.evil."),
        url.replace("v2", ".."),
    ):
        with pytest.raises(ValueError):
            build_cache.font_urls(style(url) + style(alt))
    for suffix in [b'@import "x";', b"url(//test)", b"<html/>", b"\\2F"]:
        with pytest.raises(ValueError):
            build_cache.font_urls(style(url) + suffix)


def test_body_revalidated_before_reuse_and_receipt_not_a_fetch_target(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(build_cache, "CACHE", tmp_path)
    calls = []

    def get(req):
        calls.append(str(req.url))
        return httpx.Response(
            200, content=b"valid", headers={"Content-Type": "text/css"}
        )

    url = build_cache.CSS + "family=Inter"
    with httpx.Client(transport=httpx.MockTransport(get)) as client:
        row, raw = build_cache.download(client, url, "text/css")
        assert build_cache.download(client, url, "text/css") == (
            row,
            raw,
        ) and calls == [url]
        (tmp_path / row["sha256"]).write_bytes(b"other")
        assert build_cache.download(client, url, "text/css") == (row, raw)
        receipt = next(tmp_path.glob("*.json"))
        receipt.write_text(json.dumps({**row, "url": "http://127.0.0.1"}))
        assert build_cache.download(client, url, "text/css") == (row, raw)
        assert calls == [url] * 3
        with pytest.raises(ValueError):
            build_cache.download(client, url, "text/css", integrity="sha512-fake")


def test_build_watch_is_monotonic_and_cannot_invent_success():
    watch = build_progress.Watch("builder", "/tmp/project/app")
    assert not watch.observe(0, b"arbitrary output")
    assert watch.observe(0, b"Building for production")
    assert not watch.observe(0, b"Building for production")
    assert watch.observe(45, b"")
    assert not watch.observe(9, b"repeating")
    assert not watch.observe(45, b"repeating")
    assert watch.observe(None, b"rendering chunks")
    assert watch.receipt()["renewals"] == 3
    assert "status" not in watch.receipt()
    with pytest.raises(ValueError):
        build_progress.Watch("builder", "/tmp/project/../app")


def test_build_watch_renews_only_observed_progress_and_returns_real_exit(monkeypatch):
    class Process:
        def __init__(self, *args, stdout, **kw):
            self.waits = 0
            self.stdout = stdout
            self.returncode = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = -1

        def wait(self, timeout=None):
            if self.returncode is not None:
                return self.returncode
            self.waits += 1
            if self.waits < 3:
                raise subprocess.TimeoutExpired("docker", 1)
            self.stdout.write(b"report")
            self.returncode = 2

    monkeypatch.setattr(source_runner.subprocess, "Popen", Process)
    clock = iter([0, 100, 200, 300, 400])
    monkeypatch.setattr("time.monotonic", lambda: next(clock))
    r = source_runner.docker(
        "exec",
        "test",
        progress=lambda stream: True,
        capture=True,
        check=False,
        timeout=10,
    )
    assert r.returncode == 2 and r.stdout == b"report"
    with pytest.raises(ValueError, match="超时"):
        source_runner.docker(
            "exec", "test", progress=lambda stream: False, check=False, timeout=10
        )


def test_watch_cannot_extend_on_cpu_bound_spin_or_counter_rollback():
    from io import BytesIO
    import hashlib

    watch = build_progress.Watch("task", "/tmp/project")
    assert watch.idle_seconds(600) == 600
    watch.record_pressure(0, 1_000_000)
    watch.record_pressure(10, 0)
    assert watch.idle_seconds(600) == 600
    watch.record_pressure(15, 100_000_000)
    assert watch.idle_seconds(600) == 595
    watch.record_pressure(700, 900_000_000)
    assert watch.idle_seconds(840) == 600
    assert watch.idle_seconds(600) == 360
    assert watch.observe(12, b"")
    assert watch.idle_seconds(600) == 600
    body = b"X" * 1000000 + b"end"
    assert watch.read_output(BytesIO(body)) == body[:65536]
    assert watch.output_sha256 == hashlib.sha256(body).hexdigest()


def test_go_object_files_are_progress_only(monkeypatch):
    from yanzhen.acceptanything import native_progress as go

    for b, expected in ((b"   19\n", 19), (b"NaN", 0), (b"0 2", 0), (b"-1", 0)):

        def run(*args, **kwargs):
            assert (
                "go-build" in args[-1] and "*.a" in args[-1] and '-L "$d"' in args[-1]
            )
            return subprocess.CompletedProcess([], 0, b)

        monkeypatch.setattr(go, "docker", run)
        assert go.go_compile_units("test") == expected


@pytest.mark.parametrize("driver", ["next", "nuxt", "gatsby", "astro", "remix"])
def test_dual_client_server_builds_use_ephemeral_disk(tmp_path, driver):
    from yanzhen.acceptanything.assets import needs_build_volume
    import json

    frame = {
        "dependencies": {driver: "2.4.1"},
        "scripts": {"build": "cross-env NODE_ENV=production " + driver + " build"},
    }
    path = tmp_path / "package.json"
    path.write_text(json.dumps(frame))
    assert needs_build_volume(tmp_path, ".")
    frame["scripts"]["build"] = "different-" + driver + " build"
    path.write_text(json.dumps(frame))
    assert not needs_build_volume(tmp_path, ".")
    frame["scripts"]["build"] = driver + " build"
    frame["dependencies"] = {}
    path.write_text(json.dumps(frame))
    assert not needs_build_volume(tmp_path, ".")
