"""First-use sequence protocol, using an offline browser and no external services."""

import asyncio
import json
import runpy
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from playwright.async_api import APIRequestContext, Route, async_playwright

from yanzhen.acceptanything import installer_sequence as wizard
from yanzhen.acceptanything.interruption import unresolved
from yanzhen.verifyagent.schema import digest

ORIGIN = "http://127.0.0.1:38937"
INSTALL = "/setup"
ENDPOINT = "/setup/step"
GUARD = "proof" * 8
PAGE = f"""<html><head><title>Installation</title>
<meta name="csrf-token" content="{GUARD}"></head><body>
<h1>Initial setup</h1><script>
document.addEventListener('DOMContentLoaded',()=> {{
   async function go(n) {{
      const reply=await fetch('{ENDPOINT}',{{method:'POST',
          headers:{{'Content-Type':'application/json','Accept':'application/json'}},
          body:JSON.stringify({{_token:'{GUARD}',index:n}})}});
      let value=await reply.json();
      if (value.hasNext) go(n+1);
   }}
   go(0);
}});
</script></body></html>"""
LOGIN = """<form action="/register" method="post">
<input type="email"><input type="password"></form>"""
NETWORK = "8" * 64
GATEWAY = "9" * 64


@pytest.fixture(scope="module")
def verifier():
    path = (
        Path(__file__).parents[1]
        / "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
    return runpy.run_path(str(path))


def deployment():
    ids = {"application": "a" * 64, "database": "b" * 64, "yz-edge": "c" * 64}
    profile = {
        "kind": "artisan_migrate",
        "mode": "isolated_new_database",
        "framework": "laravel",
        "database": "mysql",
    }
    env = {
        "environment": "isolated",
        "snapshot": "d" * 64,
        "ready": {
            "application": "application",
            "probe": "/",
            "status": 302,
            "ui": None,
        },
        "readiness_history": [{"landing": {"path": INSTALL, "status": 200, "hops": 1}}],
        "services": [
            {
                "name": "application",
                "container": ids["application"],
                "source_readonly": True,
                "entry": "public/index.php",
                "port": 8080,
                "stages": ["install", "migrate", "serve"],
            },
            {
                "name": "database",
                "container": ids["database"],
                "requested": "mariadb:10.6",
                "probe": {"state": "ready", "method": "database-query"},
            },
            {"name": "yz-edge", "container": ids["yz-edge"]},
        ],
        "php_initialization": {
            "profile": profile,
            "state": "service_responded",
            "app_env": "staging",
            "entry": "artisan migrate --no-interaction",
        },
        "recovery": [],
    }
    prefix = "yz-job-" + "6" * 32
    return NS(
        origin=ORIGIN,
        info=env,
        project={"source_sha256": env["snapshot"]},
        services=ids,
        sessions={},
        library=[],
        fixture=None,
        issues=[],
        primary=("application", 8080),
        prefix=prefix,
        net=prefix + "-internal",
        networks=[NETWORK, GATEWAY],
    )


def providers(mp, sb, *, rows=None, other=False, shared=False):
    counts = {"migrations": 2, "users": 0, "settings": 4, "records": 0}
    counts.update(rows or {})

    def command(*args, **kw):
        if args[0] == "port":
            return ORIGIN.split("//")[1]
        if args[0] == "network":
            if ".Containers" in args[3]:
                return " ".join(sb.services.values()) + (" client" if shared else "")
            return f"{sb.net} true {sb.prefix}"
        if args[0] == "inspect":
            container = args[-1]
            if container == "a" * 64:
                return f"{container} {sb.prefix} true true {NETWORK}"
            owner = "elsewhere" if other else sb.prefix
            suffix = " " + GATEWAY if container == "c" * 64 else ""
            return f"{container} {owner} true {NETWORK}{suffix}"
        if args[0] == "exec":
            assert args[1] == "b" * 64 and args[2:4] == ("sh", "-ec")
            assert args[-1].startswith("SELECT ")
            if "information_schema" in args[-1]:
                return "\n".join(counts)
            return "\n".join(f"{name}\t{n}" for name, n in counts.items())
        raise AssertionError(args[0])

    mp.setattr(wizard, "call", command)
    mp.setattr(wizard.artisan_identity, "call", command)
    mp.setattr(wizard, "MANAGED_ORIGINS", {ORIGIN})
    mp.setattr(wizard.artisan_identity, "MANAGED_ORIGINS", {ORIGIN})
    mp.setattr("yanzhen.verifyagent.projects.MANAGED_ORIGINS", {ORIGIN})
    return counts


@pytest.mark.parametrize(
    "provider,quote,separator", [("mariadb", chr(96), "\t"), ("postgres", '"', "|")]
)
def test_quoted_identifiers_with_digit_prefix(monkeypatch, provider, quote, separator):
    counts = {"migrations": 2, "users": 0, "2026_history": 0, "2fa_tokens": 2, "041": 1}

    def command(*args, **kwargs):
        statement = args[-1]
        if "information_schema" in statement:
            return "\n".join(counts)
        prefix = '"public".' if provider == "postgres" else ""
        expected = " UNION ALL ".join(
            f"SELECT '{name}', COUNT(*) FROM {prefix}{quote}{name}{quote}"
            for name in counts
        )
        assert statement == expected
        return "\n".join(f"{name}{separator}{n}" for name, n in counts.items())

    monkeypatch.setattr(wizard, "call", command)
    assert wizard._query("db", provider) == counts


def test_numbered_table_is_covered_by_freshness_and_identity_checks(monkeypatch):
    sb = deployment()
    counts = providers(monkeypatch, sb, rows={"2fa_tokens": 0, "2026_members": 0})
    before = wizard._inventory(sb, True)
    assert before["tables"] == len(counts) and before["counts_sha256"] == digest(counts)
    assert before["identity_tables"] == 2
    counts["2fa_tokens"] = 1
    with pytest.raises(ValueError, match="populated"):
        wizard._inventory(sb, True)
    counts.update({"2fa_tokens": 0, "2026_members": 1})
    with pytest.raises(ValueError, match="identity"):
        wizard._inventory(sb, True)
    with pytest.raises(ValueError, match="identity"):
        wizard._inventory(sb)


def test_counts_reserved_for_a_fresh_database(monkeypatch):
    sb = deployment()
    counts = providers(monkeypatch, sb)
    before = wizard._inventory(sb, True)
    assert before["counts_sha256"] == digest(counts)
    assert before["business_rows"] == before["identities"] == 0
    counts.update(records=2)
    with pytest.raises(ValueError):
        wizard._inventory(sb, True)
    assert wizard._inventory(sb)["business_rows"] == 2
    counts.update(users=1)
    with pytest.raises(ValueError):
        wizard._inventory(sb)


@pytest.mark.parametrize(
    "mode",
    [
        "shared",
        "unowned",
        "role",
        "session",
        "source",
        "ready",
        "mounted",
        "db",
        "stale",
        "lease",
        "mixed",
        "other",
        "frozen",
        "partial",
        "fixture",
        "missing",
        "staging",
        "metadata",
        "port",
        "prerequisite",
        "newtable",
    ],
)
def test_refuse_lease_drift(monkeypatch, mode):
    sb = deployment()
    rows = providers(monkeypatch, sb, shared=mode == "shared", other=mode == "unowned")
    if mode == "role":
        sb.info["state"] = {"roles": ["admin"]}
    if mode == "session":
        sb.sessions["member"] = 1
    if mode == "source":
        sb.project["source_sha256"] = "f" * 64
    if mode == "ready":
        sb.info["ready"]["probe"] = "/api/"
    if mode == "mounted":
        sb.info["services"][0]["source_readonly"] = False
    if mode == "db":
        sb.info["services"][1]["probe"]["state"] = "unknown"
    if mode == "stale":
        sb.info["onboarding"] = {}
    if mode == "lease":
        sb.info["services"][2]["container"] = "d" * 64
    if mode == "mixed":
        sb.networks.append("5" * 64)
    if mode == "other":
        sb.services["detached"] = "0" * 64
    if mode == "frozen":
        sb.info["services"][0]["stages"].remove("migrate")
    if mode == "partial":
        sb.info["ready"]["partial"] = True
    if mode == "fixture":
        sb.fixture = {"id": 1}
    if mode == "missing":
        rows.pop("users")
    if mode == "staging":
        sb.info["php_initialization"]["app_env"] = "production"
    if mode == "metadata":
        rows["migrations"] = 0
    if mode == "port":
        sb.primary = ("application", 80)
    if mode == "prerequisite":
        sb.info["identity_seed"] = {}
    if mode == "newtable":
        rows["team_members"] = 1
    with pytest.raises(ValueError):
        wizard._inventory(sb, True)


@pytest.mark.parametrize("format_", ["mariadb", "postgres"])
def test_large_database_query(monkeypatch, format_):
    names = [f"table_{i}" for i in range(130)]
    separator = "\t" if format_ == "mariadb" else "|"
    calls = []

    def command(*args, **kwargs):
        assert args[:4] == ("exec", "db", "sh", "-ec")
        assert '"$1"' in args[4] and args[-1].startswith("SELECT ")
        if "information_schema" in args[-1]:
            return "\n".join(names)
        calls.append(args[-1])
        if format_ == "postgres":
            assert '"public".' in args[-1]
        return "\n".join(
            name + separator + "0" for name in names if "'" + name + "'" in args[-1]
        )

    monkeypatch.setattr(wizard, "call", command)
    assert wizard._query("db", format_) == dict.fromkeys(names, 0)
    assert len(calls) == 3


@pytest.mark.parametrize(
    "table,reply",
    [
        ("", ""),
        ("same\nsame", ""),
        ("weird.name", ""),
        ("2fa-tokens", ""),
        ("2'notes", ""),
        ('3"items', ""),
        ("4" + chr(96) + "items", ""),
        ("5 profiles", ""),
        ("6records\n6records", ""),
        ("7users", "7users\t0\n7users\t0"),
        ("8orders", "orders\t0"),
        ("9logs", ""),
        ("users", "other\t2"),
        ("users", "users\t-1"),
        ("users\nlogs", "users\t0"),
        ("users", "users\t0\nusers\t1"),
    ],
)
def test_ambiguous_database_result(monkeypatch, table, reply):
    def command(*args, **kwargs):
        return table if "information_schema" in args[-1] else reply

    monkeypatch.setattr(wizard, "call", command)
    with pytest.raises(ValueError):
        wizard._query("db", "mariadb")


class Result:
    def __init__(self, url, status, raw=b"", **headers):
        self.status = status
        self.url = url
        self.raw = raw
        self.headers = headers

    async def body(self):
        return self.raw


class Choice:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.max_calls = 0

    async def complete(self, task, request, schema):
        assert task == "restore_environment" and GUARD not in str(request)
        assert list(request["options"]) == ["1"]
        self.calls.append(request)
        if self.mode == "offline":
            raise ValueError("offline")
        return schema(
            choice=0 if self.mode == "declined" else 1,
            purpose="仅尝试本机空库的已观测向导",
        )


async def offline(mp, browser, mode):
    sb = deployment()
    counts = providers(mp, sb)
    calls = []
    reads = []
    saved = []
    apis = []
    html = PAGE
    if mode == "fetch_suppressed":
        html = html.replace(
            "method:'POST'", "method:'POST',referrerPolicy:'no-referrer'"
        )
    if mode == "gap":
        html = html.replace("go(n+1)", "go(n+2)")
    if mode == "same":
        html = html.replace("go(n+1)", "go(n)")
    if mode == "conflict":
        html = html.replace("go(0);", "go(0);go(0);")
    if mode == "scope":
        html = html.replace(ENDPOINT, "https://example.invalid/setup/step")
    if mode == "challenge":
        html = html.replace("Initial setup", "Installation with CAPTCHA")
    if mode == "credential":
        html = html.replace(
            "headers:{", "headers:{'Authorization':'Bearer local-fixture',"
        )
    if mode == "another":
        html = html.replace("go(0);", "go(1);")
    if mode == "payload":
        html = html.replace("index:n", "index:n,extra:'data'")
    if mode == "drift":
        html = html.replace(
            "go(n+1);",
            "{document.querySelector('h1').innerText='Check your inbox';go(n+1);}",
        )
    if mode == "reused":
        html = html.replace("go(0);", "go(4);")
    if mode == "changed":
        html = html.replace(
            "go(n+1);", "{document.querySelector('meta').content='changed';go(n+1);}"
        )
    if mode == "form":
        html = html.replace("<h1>", "<input type='checkbox'><h1>")
    if mode == "handoff":
        html = html.replace("go(n+1);", "{go(n+1);go(n+1);}")

    async def get(api, url, **kwargs):
        assert kwargs.get("max_redirects") == kwargs.get("max_retries") == 0
        reads.append(url)
        if url == ORIGIN + "/":
            apis.append(api)
            if calls:
                if mode == "remote_readback":
                    return Result(url, 302, location="https://example.invalid/login")
                return Result(url, 302, location="/register")
            return Result(url, 302, location=INSTALL)
        if url == ORIGIN + INSTALL:
            headers = {"content-type": "text/html"}
            if mode == "no_referrer":
                headers["referrer-policy"] = "no-referrer"
            return Result(url, 200, html.encode(), **headers)
        assert url == ORIGIN + "/register"
        body = LOGIN if mode != "no_form" else "<p>ok</p>"
        return Result(
            url, 200, body.encode(), **{"content-type": "text/html; charset=UTF-8"}
        )

    async def fetch(route, **kw):
        req = route.request
        assert kw.get("max_redirects") == kw.get("max_retries") == 0
        assert req.method == "POST" and req.url == ORIGIN + ENDPOINT
        assert saved[-1]["sequence"]["events"][-1]["state"] == "pending"
        assert saved[-1]["state"] == "unconfirmed"
        data = json.loads(req.post_data)
        calls.append(data["index"])
        counts["records"] += 1
        if mode == "timeout":
            raise TimeoutError("response lost")
        if mode == "cancel":
            raise asyncio.CancelledError
        if mode == "identity":
            counts["users"] = 1
        if mode == "invalid":
            return Result(req.url, 200, b"[]", **{"content-type": "application/json"})
        if mode == "redirect":
            return Result(req.url, 302, location="/register")
        if mode == "initial_refusal" or mode == "stop403" and len(calls) == 2:
            return Result(req.url, 403, b"[]")
        return Result(
            req.url,
            200,
            json.dumps({"error": False, "hasNext": len(calls) < 3}).encode(),
            **{"content-type": "application/json"},
        )

    old = Route.fulfill

    async def fulfill(route, **kw):
        result = kw["response"]
        return await old(
            route, status=result.status, headers=result.headers, body=result.raw
        )

    mp.setattr(APIRequestContext, "get", get)
    mp.setattr(Route, "fetch", fetch)
    mp.setattr(Route, "fulfill", fulfill)

    async def no_send(*args, **kw):
        raise AssertionError("no unmediated requests")

    mp.setattr(Route, "continue_", no_send)
    mp.setattr(APIRequestContext, "fetch", no_send)
    model = Choice(mode)

    def save():
        saved.append(deepcopy(sb.info["recovery"][-1]))
        if (
            mode == "redeployed"
            and saved[-1]["state"] == "selected"
            and "sequence" not in saved[-1]
        ):
            counts["settings"] += 1

    ctx = await wizard._safe_context(browser)
    try:
        try:
            if mode == "outer":
                ok = await wizard.prepare(sb, model, save)
            else:
                ok = await wizard._execute(sb, model, save, browser, ctx)
        except (ValueError, TimeoutError, asyncio.CancelledError) as e:
            ok = type(e).__name__
        if sb.info["recovery"]:
            assert not await wizard.prepare(sb, model, save)
    finally:
        await ctx.close()
    assert len(model.calls) <= 1
    assert GUARD not in json.dumps(sb.info)
    if saved:
        assert saved[-1] == sb.info["recovery"][-1]
    if len(apis) > 1:
        assert len(apis) == 2 and apis[0] is not apis[1]
    return sb.info, calls, ok


@pytest.fixture(scope="module")
def records():
    async def run_all():
        cases = {}
        async with async_playwright() as driver:
            browser = await driver.chromium.launch(
                args=[
                    "--no-proxy-server",
                    "--disable-background-networking",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    "--disable-quic",
                ]
            )
            try:
                for mode in (
                    "success",
                    "outer",
                    "no_referrer",
                    "fetch_suppressed",
                    "another",
                    "conflict",
                    "handoff",
                    "changed",
                    "form",
                    "gap",
                    "same",
                    "scope",
                    "challenge",
                    "credential",
                    "payload",
                    "reused",
                    "timeout",
                    "cancel",
                    "redirect",
                    "invalid",
                    "identity",
                    "no_form",
                    "initial_refusal",
                    "stop403",
                    "declined",
                    "offline",
                    "drift",
                    "redeployed",
                    "remote_readback",
                ):
                    with pytest.MonkeyPatch.context() as mp:
                        cases[mode] = await offline(mp, browser, mode)
            finally:
                await browser.close()
        return cases

    return asyncio.run(run_all())


@pytest.mark.parametrize(
    "mode,writes,outcome,ok",
    [
        ("success", [0, 1, 2], "complete", True),
        ("outer", [0, 1, 2], "complete", True),
        ("no_referrer", [0, 1, 2], "complete", True),
        ("another", [1, 2, 3], "complete", True),
        ("stop403", [0, 1], "refused", True),
        ("gap", [0], "unconfirmed", "ValueError"),
        ("same", [0], "unconfirmed", "ValueError"),
        ("timeout", [0], "unconfirmed", "TimeoutError"),
        ("cancel", [0], "unconfirmed", "CancelledError"),
        ("redirect", [0], "unconfirmed", "ValueError"),
        ("invalid", [0], "unconfirmed", "ValueError"),
        ("identity", [0], "unconfirmed", "ValueError"),
        ("initial_refusal", [0], "unconfirmed", "ValueError"),
        ("no_form", [0, 1, 2], "unconfirmed", "ValueError"),
        ("remote_readback", [0, 1, 2], "unconfirmed", "ValueError"),
        ("redeployed", [], "blocked", "ValueError"),
        ("drift", [0], "unconfirmed", "ValueError"),
        ("changed", [0], "unconfirmed", "ValueError"),
    ],
)
def test_real_offline_wizard(verifier, records, mode, writes, outcome, ok):
    env, calls, result = records[mode]
    assert calls == writes and result == ok
    (row,) = env["recovery"]
    assert row["sequence"]["outcome"] == outcome
    verifier["verify_recovery_trial"](env, row, row["options"][0])
    if mode == "timeout":
        assert any(
            "sequence/events/0" in key
            for key in unresolved({"automation": {"environment": env}})
        )
    if mode == "stop403":
        assert row["state"] == "unconfirmed"


@pytest.mark.parametrize(
    "mode",
    [
        "scope",
        "fetch_suppressed",
        "challenge",
        "credential",
        "payload",
        "reused",
        "declined",
        "offline",
        "form",
    ],
)
def test_no_write(records, mode):
    env, calls, result = records[mode]
    assert not calls
    if mode in {"declined", "offline"}:
        (row,) = env["recovery"]
        assert row["state"] == ("declined" if mode == "declined" else "unavailable")
        assert not result and "sequence" not in row
    else:
        assert env["recovery"] == []


def mocked_request():
    frame = object()
    request = NS(
        frame=frame,
        method="POST",
        resource_type="fetch",
        redirected_from=None,
        url=ORIGIN + ENDPOINT,
        headers={
            "origin": ORIGIN,
            "referer": ORIGIN + INSTALL,
            "content-type": "application/json",
        },
        post_data_buffer=json.dumps({"index": 0, "_token": GUARD}).encode(),
        is_navigation_request=lambda: False,
    )
    page = NS(main_frame=frame, url=ORIGIN + INSTALL)
    return request, page


@pytest.mark.parametrize(
    "endpoint",
    [
        "step",
        "runTask",
        "continue",
        "start_phase",
        "runCommand",
        "processStage",
        "perform-step",
        "nextAction",
    ],
)
def test_sequence_shape(endpoint):
    req, p = mocked_request()
    dest = INSTALL + "/" + endpoint
    req.url = ORIGIN + dest
    channel, counter = wizard._shape(req, p, ORIGIN, INSTALL, GUARD)
    assert counter == 0 and channel == (dest, "index", "_token")


@pytest.mark.parametrize(
    "part,value",
    [
        ("url", ORIGIN + "/setup.php"),
        ("url", ORIGIN + "/setup/reset"),
        ("url", "https://example.invalid" + ENDPOINT),
        ("url", ORIGIN + ENDPOINT + "?mode=next"),
        ("url", ORIGIN + ENDPOINT + "#fragment"),
        ("url", ORIGIN + "/setup/../setup/step"),
        ("url", ORIGIN + "/setup/%2e%2e/setup/step"),
        ("url", ORIGIN + "/install/step"),
        ("url", ORIGIN + "/setup/runCommand/special"),
        ("url", ORIGIN + "/setup/adminCommand"),
        ("method", "DELETE"),
        ("method", "PUT"),
        ("method", "GET"),
        ("resource_type", "document"),
        ("frame", None),
        ("redirected_from", "previous"),
        ("is_navigation_request", lambda: True),
        ("header:origin", "https://example.invalid"),
        ("header:content-type", "text/plain"),
        ("header:referer", ORIGIN + "/"),
        ("header:authorization", "Bearer 1"),
        ("header:host", "example.invalid"),
        ("header:x-http-method-override", "POST"),
        ("header:x-action", "commit"),
        ("header:accept", "text/html"),
        ("header:content-encoding", "gzip"),
        ("post_data_buffer", None),
        ("post_data_buffer", b'{"index":-1,"_token":"test"}'),
        ("post_data_buffer", b'{"index":0,"_token":"test","index":1}'),
        ("post_data_buffer", b'{"index":0,"_token":"test","token":"another"}'),
        ("post_data_buffer", b'{"index":0,"_token":"other"}'),
        ("post_data_buffer", b'{"index":0}'),
        ("post_data_buffer", b'{"index":true,"_token":"test"}'),
        ("post_data_buffer", b'{"index":"1","_token":"test"}'),
        ("post_data_buffer", b'{"index":1.2,"_token":"test"}'),
        ("post_data_buffer", b'{"index":0,"_token":"test","command":"x"}'),
        ("post_data_buffer", b'{"index":NaN,"_token":"test"}'),
    ],
)
def test_reject_modified_channel(part, value):
    req, p = mocked_request()
    if part.startswith("header:"):
        req.headers[part.split(":")[1]] = value
    else:
        setattr(req, part, value)
    with pytest.raises(ValueError):
        wizard._shape(req, p, ORIGIN, INSTALL, "test")


@pytest.mark.parametrize(
    "data",
    [
        {},
        [],
        {"error": False},
        {"hasNext": False},
        {"ok": False, "more": True},
        {"error": True, "ok": True, "hasNext": True},
        {"error": False, "more": True, "hasNext": True},
        {"done": False, "ok": True, "more": True},
        {"error": False, "hasNext": "true"},
        {"success": True, "more": True, "redirect": "/next"},
        {"ok": True, "more": True, "command": "placeholder"},
        {"ok": True, "more": True, "errors": ["error"]},
        {"success": True, "hasNextInvoice": True},
    ],
)
def test_reject_inconsistent_response(data):
    with pytest.raises(ValueError):
        wizard._reply(json.dumps(data).encode())


def test_decode_progress_only():
    status = {
        "error": False,
        "done": True,
        "hasNextCommand": True,
        "errorMessage": None,
        "previous": "not executed by client",
    }
    assert wizard._reply(json.dumps(status).encode()) is True
    assert wizard._reply(b'{"success":true,"has_next_step":false}') is False
    with pytest.raises(ValueError):
        wizard._reply(b'{"ok":true,"ok":true,"more":false}')


@pytest.mark.parametrize(
    "html",
    [
        LOGIN.replace('method="post"', 'method="get"'),
        LOGIN.replace("/register", "/elsewhere"),
        LOGIN.replace(
            'action="/register"', 'action="https://example.invalid/register"'
        ),
        LOGIN.replace('type="password"', 'type="password" value="prior"'),
        LOGIN.replace('type="password"', 'type="password" formaction="/login"'),
        LOGIN * 2,
        '<base href="https://example.invalid/">' + LOGIN,
        LOGIN.replace('type="email"', 'type="file"'),
        "<p>ok</p>",
    ],
)
def test_reject_unverified_identity_form(html):
    with pytest.raises(ValueError):
        wizard._form(ORIGIN, "/register", html.encode())


def recalculate(row):
    action = row["options"][0]
    action["channel_sha256"] = digest(action["channel"])
    row["binding"] = digest([row["observed"], row["options"]])
    row["input_digest"] = digest(
        {
            "observed": row["observed"],
            "options": {"1": action},
            "instruction": row["instruction"],
        }
    )
    receipt = row["sequence"]
    last = None
    for event in receipt["events"]:
        fields = {
            k: event[k]
            for k in (
                "index",
                "channel_sha256",
                "view_sha256",
                "before",
                "request_sha256",
                "method",
            )
        }
        fields["state"] = "pending"
        event["binding"] = digest([row["binding"], last, fields])
        last = event
    receipt["digest"] = digest(
        [row["binding"], {k: v for k, v in receipt.items() if k != "digest"}]
    )


@pytest.mark.parametrize(
    "path,value",
    [
        ("environment", "test"),
        ("php_initialization.state", "pending"),
        ("php_initialization.app_env", "production"),
        ("php_initialization.profile.mode", "shared"),
        ("php_initialization.profile.framework", "unknown"),
        ("services.0.source_readonly", False),
        ("services.1.probe.state", "unknown"),
        ("services.2.container", "4" * 64),
        ("ready.ui", "application"),
        ("ready.probe", "/dashboard"),
        ("ready.status", 200),
        ("readiness_history.0.landing.path", "/install"),
        ("readiness_history.0.landing.hops", True),
        ("row.options.0.channel.0", "https://elsewhere/setup/step"),
        ("row.options.0.channel.1", "command"),
        ("row.options.0.channel.2", "identity"),
        ("row.options.0.mail", True),
        ("row.options.0.protocol", True),
        ("row.options.0.method", "PUT"),
        ("row.options.0.start", False),
        ("row.selection.choice", True),
        ("row.observed.status", 302),
        ("row.observed.identity", True),
        ("row.observed.snapshot", "5" * 64),
        ("row.observed.before.business_rows", 1),
        ("row.observed.before.gateway", "3" * 64),
        ("row.observed.before.counts_sha256", "unavailable"),
        ("row.observed.landing.0.path", "/login"),
        ("row.observed.landing.0.status", 300),
        ("row.observed.landing.1.path", "/admin"),
        ("row.sequence.events.0.index", False),
        ("row.sequence.events.0.method", "GET"),
        ("row.sequence.events.1.index", 0),
        ("row.sequence.events.2.index", 4),
        ("row.sequence.events.0.state", "pending"),
        ("row.sequence.events.0.more", False),
        ("row.sequence.events.1.status", 403),
        ("row.sequence.events.1.status", 200.0),
        ("row.sequence.events.1.channel_sha256", "7" * 64),
        ("row.sequence.events.1.before.identities", 1),
        ("row.sequence.events.1.before.identities", False),
        ("row.sequence.events.2.before.tables", 1),
        ("row.sequence.events.1.before.application", "5" * 64),
        ("row.sequence.events.2.response_bytes", 0),
        ("row.sequence.events.2.more", True),
        ("row.sequence.events.2.secret", "unknown"),
        ("row.sequence.events.0.request_sha256", "invalid"),
        ("row.sequence.events.0.response_sha256", "invalid"),
        ("row.sequence.outcome", "refused"),
        ("row.state", "verified"),
        ("row.error", "uncertain"),
        ("row.sequence.readback.after.identities", 1),
        ("row.sequence.readback.form", "admin"),
        ("row.sequence.readback.landing.1.status", 302),
        ("row.sequence.readback.landing.1.path", "/setup"),
        ("row.sequence.readback.after.database", "c" * 64),
    ],
)
def test_reject_resealed_forgery(verifier, records, path, value):
    env = deepcopy(records["success"][0])
    (row,) = env["recovery"]
    node = env if not path.startswith("row.") else row
    *parts, field = path.removeprefix("row.").split(".")
    for name in parts:
        node = node[int(name)] if isinstance(node, list) else node[name]
    if isinstance(node, list):
        node[int(field)] = value
    else:
        node[field] = value
    recalculate(row)
    with pytest.raises(ValueError):
        verifier["verify_recovery_trial"](env, row, row["options"][0])


@pytest.mark.parametrize(
    "mode",
    [
        "success",
        "declined",
        "timeout",
        "cancel",
        "no_form",
        "stop403",
        "gap",
        "redeployed",
    ],
)
def test_deployment_proof_linkage(verifier, records, mode):
    env = deepcopy(records[mode][0])
    (row,) = env["recovery"]
    plan = {
        "automation": {"environment": env},
        "project": {"source_sha256": env["snapshot"]},
    }
    leaf = {
        "status": "completed",
        "request_sent": True,
        "input_digest": row["input_digest"],
    }
    call = {
        "underlying_call": leaf,
        "task": "restore_environment",
        "status": "completed",
        "input_digest": row["input_digest"],
        "runtime": {"framework": "openjiuwen"},
    }
    run = {
        "model": {"calls": [call]},
        "design_review": [
            {"metadata": leaf, "unvalidated_model_candidate": row["selection"]}
        ],
    }
    verifier["verify_recovery"](run, plan)
    env["recovery"].append(deepcopy(row))
    with pytest.raises(ValueError):
        verifier["verify_recovery"](run, plan)
    env["recovery"].pop()
    if mode not in {"success", "stop403"}:
        env["onboarding"] = {"state": "verified"}
        with pytest.raises(ValueError):
            verifier["verify_recovery"](run, plan)
        env.pop("onboarding")
    call["input_digest"] = "0" * 64
    with pytest.raises(ValueError):
        verifier["verify_recovery"](run, plan)


@pytest.mark.parametrize("mode,preceding", [("conflict", []), ("handoff", [0])])
def test_parallel_page_requests_never_replay(verifier, records, mode, preceding):
    env, calls, _ = records[mode]
    assert calls == preceding
    if env["recovery"]:
        (row,) = env["recovery"]
        assert row["state"] in ("blocked", "unconfirmed")
        verifier["verify_recovery_trial"](env, row, row["options"][0])


def test_preparation_skips_other_environments_and_denies_resume(monkeypatch):
    sb = deployment()
    providers(monkeypatch, sb)
    sb.info["readiness_history"][-1]["landing"]["path"] = "/login"
    assert asyncio.run(wizard.prepare(sb, None, lambda: None))
    sb.info["recovery"].append({"options": [{"kind": "first_run"}]})
    assert not asyncio.run(wizard.prepare(sb, None, lambda: None))


@pytest.mark.parametrize(
    "value",
    [
        "/setup?arg=x",
        "//remote.invalid/setup",
        "/home/../setup",
        "/setup/",
        "http://127.0.0.1:40000/setup",
        "/login",
        "/signup",
        "/admin",
        "https://example.invalid/account",
    ],
)
def test_forbid_ambiguous_redirect(value):
    async def get(url, **kwargs):
        if url == ORIGIN + "/":
            return Result(url, 302, location=value)
        return Result(url, 302, location="/setup")

    with pytest.raises(ValueError):
        asyncio.run(wizard._landing(NS(request=NS(get=get)), ORIGIN))


@pytest.mark.parametrize(
    "where", ["request", "response", "result", "readback", "first", "role"]
)
def test_observation_and_transport_integrity(verifier, records, where):
    env = deepcopy(records["success"][0])
    (row,) = env["recovery"]
    seq = row["sequence"]
    if where == "request":
        seq["events"][1]["request_sha256"] = seq["events"][0]["request_sha256"]
        recalculate(row)
    if where == "response":
        seq["events"][0]["response_sha256"] = "0" * 64
    if where == "result":
        seq["outcome"] = "unconfirmed"
    if where == "readback":
        seq["readback"]["source_sha256"] = row["observed"]["source_sha256"]
        recalculate(row)
    if where == "first":
        seq["events"].pop(0)
        recalculate(row)
    if where == "role":
        row["observed"]["before"]["identities"] = 1
        recalculate(row)
    with pytest.raises(ValueError):
        verifier["verify_recovery_trial"](env, row, row["options"][0])


def test_cancellation_clears_only_held_requests():
    decisions = []

    class Mock:
        async def abort(self, code):
            assert gate.closed
            decisions.append(code)

    gate = wizard.Paused(None, ORIGIN, INSTALL, GUARD, None)
    gate.held.add(Mock())
    asyncio.run(gate.cancel())
    asyncio.run(gate.cancel())
    assert not gate.held and decisions == ["blockedbyclient"]


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "null"},
        {"origin": "https://example.invalid"},
        {"origin": ""},
        {"referer": ""},
        {"referer": ORIGIN + INSTALL},
        {"referer": "https://example.invalid/setup"},
        {"sec-fetch-site": "same-site"},
        {"sec-fetch-site": "cross-site"},
        {"authorization": "Bearer example"},
    ],
)
def test_document_policy_never_exempts_origin_or_accepts_conflicts(headers):
    req, p = mocked_request()
    req.headers.pop("referer", None)
    req.headers.update(headers)
    with pytest.raises(ValueError, match="headers"):
        wizard._shape(req, p, ORIGIN, INSTALL, "test", no_referrer=True)


@pytest.mark.parametrize(
    "policy,url,status,expected",
    [
        ("no-referrer", ORIGIN + INSTALL, 200, True),
        ("NO-REFERRER", ORIGIN + INSTALL, 200, True),
        ("no-referrer", ORIGIN + INSTALL, 302, False),
        ("no-referrer", ORIGIN + "/other", 200, False),
        ("no-referrer, other", ORIGIN + INSTALL, 200, False),
        ("same-origin", ORIGIN + INSTALL, 200, False),
        ("no-referrer-when-downgrade", ORIGIN + INSTALL, 200, False),
        ("", ORIGIN + INSTALL, 200, False),
    ],
)
def test_policy_bound_to_landing(policy, url, status, expected):
    landing = Result(url, status, **{"referrer-policy": policy})
    gate = wizard.Paused(None, ORIGIN, INSTALL, GUARD, landing)
    assert gate.no_referrer is expected
