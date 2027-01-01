"""Gateway probes use a synthetic HTTP transport and fake container responses."""

from types import SimpleNamespace

import httpx
import pytest

from yanzhen.acceptanything import sandbox

BASE = "http://127.0.0.1:43170"
STALE = "http://127.0.0.1:43169"
HOME = b"<html><head><title>Example</title></head><body>Example</body></html>"
SPEC = b'{"openapi":"3.1.0","paths":{"/items":{}}}'


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    original = httpx.Client
    monkeypatch.setattr(sandbox, "MANAGED_ORIGINS", {STALE})
    monkeypatch.setattr(sandbox.time, "sleep", lambda _: None)
    monkeypatch.setattr(sandbox, "obtain", lambda *args: ["image"])

    def build(routes, *, paired=False, alive=True):
        requests = []

        def router(request):
            assert str(request.url).startswith(BASE + "/")
            assert request.method == "GET"
            requests.append(request.url.path)
            return routes.get(request.url.path, httpx.Response(404, text="not found"))

        def command(*args, **kwargs):
            if args[0] == "inspect":
                return "yes" if alive else "exited 1 false"
            if args[0] == "port":
                return BASE.removeprefix("http://")
            return ""

        def client(**kwargs):
            assert not kwargs["follow_redirects"] and not kwargs["trust_env"]
            return original(transport=httpx.MockTransport(router), **kwargs)

        monkeypatch.setattr(sandbox, "call", command)
        monkeypatch.setattr(sandbox.httpx, "Client", client)
        return SimpleNamespace(
            primary=("api", 8000),
            ui=("app", 3000) if paired else None,
            root=tmp_path / "source",
            services={"api": "id-a", "app": "id-b"},
            start=lambda *a, **kw: "gateway",
            network=lambda _: "local",
            origin=STALE,
            pending_overlay=None,
            info={"services": [], "ready": {"probe": "/stale"}},
            issues=[],
            requests=requests,
        )

    return build


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(404, text="This route does not exist"),
        httpx.Response(403, text="Login required"),
        httpx.Response(204),
        httpx.Response(200, content=b"  "),
        httpx.Response(200, json={"error": "missing"}),
        httpx.Response(200, text="<title>Welcome to nginx!</title>"),
        httpx.Response(200, text="<h1>404 Not Found</h1>"),
        httpx.Response(302, headers={"location": "https://example.invalid/help"}),
        httpx.Response(302, headers={"location": "//example.invalid/help"}),
        httpx.Response(302, headers={"location": "/logout"}),
        httpx.Response(302, headers={"location": "/admin/confirm/"}),
        httpx.Response(302, headers={"location": "/login?session=personal"}),
        httpx.Response(302, headers={"location": "/login"}),
    ],
)
def test_reject_failed_or_ambiguous_entry_and_clear_old_lease(gateway, response):
    sb = gateway({"/": response, "/healthz": httpx.Response(200, text="ok")})
    with pytest.raises(ValueError, match="未能确认"):
        sandbox.Sandbox.gateway(sb)
    assert not sandbox.MANAGED_ORIGINS and "ready" not in sb.info
    assert "/logout" not in sb.requests and "/admin/confirm/" not in sb.requests
    assert "personal" not in str(sb.info)


def test_local_redirect_checks_actual_landing(gateway):
    sb = gateway(
        {
            "/": httpx.Response(302, headers={"location": "/login/?next=%2F"}),
            "/login/": httpx.Response(200, content=HOME),
        }
    )
    sandbox.Sandbox.gateway(sb)
    assert sb.info["ready"]["status"] == 302
    assert sb.info["readiness_history"][-1]["redirect_200"] == 1
    assert sb.requests == ["/", "/login/"]
    assert sandbox.MANAGED_ORIGINS == {BASE}


@pytest.mark.parametrize("code", [404, 500])
def test_retain_partial_api_independently_of_homepage(gateway, code):
    sb = gateway(
        {"/": httpx.Response(code), "/api/": httpx.Response(200, json=[{"id": 1}])}
    )
    sandbox.Sandbox.gateway(sb)
    assert sb.info["ready"] == {
        "probe": "/api/",
        "status": 200,
        "partial": True,
        "application": "api",
        "ui": None,
    }
    assert sb.issues and sandbox.MANAGED_ORIGINS == {BASE}


def test_frontend_must_not_pass_on_behalf_of_api(gateway):
    sb = gateway(
        {
            "/": httpx.Response(200, content=HOME),
            "/api/": httpx.Response(200, content=HOME),
            "/openapi.json": httpx.Response(200, content=HOME),
        },
        paired=True,
    )
    with pytest.raises(ValueError, match="未能确认"):
        sandbox.Sandbox.gateway(sb)
    assert "ready" not in sb.info and not sandbox.MANAGED_ORIGINS


def test_paired_api_can_be_checked_when_frontend_unavailable(gateway):
    sb = gateway(
        {
            "/api/": httpx.Response(200, json=[]),
            "/": httpx.Response(200, text="<title>Welcome to nginx!</title>"),
        },
        paired=True,
    )
    sandbox.Sandbox.gateway(sb)
    assert sb.info["ready"]["partial"] and sb.info["ready"]["ui"] is None
    assert sb.info["ready"]["probe"] == "/api/"
    assert sb.issues


@pytest.mark.parametrize(
    "path,body", [("/openapi.json", SPEC), ("/api/", b'{"items":[]}')]
)
def test_paired_requires_independent_http_observations(gateway, path, body):
    sb = gateway(
        {
            path: httpx.Response(200, content=body),
            "/": httpx.Response(200, content=HOME),
        },
        paired=True,
    )
    sandbox.Sandbox.gateway(sb)
    assert sb.info["ready"] == {
        "probe": path,
        "application": "api",
        "ui": "app",
        "status": 200,
    }
    assert "/" in sb.requests and path in sb.requests
    assert not sb.issues


def test_no_lease_after_exit_between_response_and_ready(gateway):
    sb = gateway({"/": httpx.Response(200, content=HOME)}, alive=False)
    with pytest.raises(ValueError, match="进程已退出"):
        sandbox.Sandbox.gateway(sb)
    assert "ready" not in sb.info and not sandbox.MANAGED_ORIGINS
