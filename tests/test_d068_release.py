"""The candidate deployment must be independently usable and prove its source."""

import asyncio
import runpy
from copy import deepcopy

import httpx
import pytest

from yanzhen.acceptanything import django_recovery, environments, recovery, sandbox
from yanzhen.acceptanything import django_release as release

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
BASE = "sha256:" + "3" * 64
WORKER = "sha256:" + "4" * 64
ORIGIN = "http://127.0.0.1:49181"
SECOND = "http://127.0.0.1:49182"
SETTINGS = """from config import settings as make
cfg,meta=make()
DEBUG = cfg.getboolean("site","debug")
SITE_URL = cfg.get("site","url")
STATIC_ROOT="/tmp/var"
STATIC_URL="/static/"
VITE_DEV_MODE = DEBUG
"""
CONFIG = """raise AssertionError("unexpected import")
MAP={"site":{"debug":{"env":os.getenv("PORTAL_DEBUG")},"url":{"env":os.getenv("PORTAL_SITE_URL")}}}
def bind(layer): return MAP
def settings(): return bind("env"), {}
"""
CODE = """class Command(BaseCommand):
    def handle(self,*args,**options):
        subprocess.check_call(["npm","ci"])
        subprocess.run(["npm","run","build"])
        call_command("collectstatic",interactive=False)
"""
ENTRY = """os.environ.setdefault("DJANGO_SETTINGS_MODULE","portal.settings")
execute_from_command_line(sys.argv)
"""
IMPL = "src/portal/management/commands/build_static.py"


def put(root, key, value):
    path = root / key
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(value)
    return path


def service(image, ident, stages):
    return dict(
        name="application",
        image=image,
        container=ident * 64,
        entry="src/manage.py runserver",
        source_readonly=True,
        stages=stages,
    )


@pytest.fixture
def active(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "MANAGED_ORIGINS", {ORIGIN})
    root = tmp_path / "source"
    put(root, "src/portal/settings.py", SETTINGS)
    put(root, "src/config.py", CONFIG)
    put(root, "src/manage.py", ENTRY)
    put(root, "src/portal/__main__.py", ENTRY)
    put(root, IMPL, CODE)
    put(root, "docs/deployment.rst", "Deployment\n $ python -m portal build_static\n")
    put(root, "pyproject.toml", "")
    project = dict(
        source_sha256="f" * 64,
        runners={"wheel": WORKER, "django-test": BASE},
        wheel_toolchain="e" * 64,
        django_settings="portal.settings",
        workdirs={"django-test": "src"},
        files=6,
    )
    obj = sandbox.Sandbox("test", project)
    obj.root = root
    obj.origin = ORIGIN
    obj.sessions = {"member": ("a", "old")}
    obj.info.update(
        recovery=[],
        ready=dict(status=200, application="application", probe="/"),
        state=dict(
            framework="django",
            roles=["member"],
            asset_mode=dict(debug=True, vite=True, loopback_port=3333),
        ),
        services=[service(BASE, "a", ["fixtures", "serve"])],
        dependencies=[
            dict(
                stack="python-node",
                base=BASE,
                manifest="e" * 64,
                image=WORKER,
                status="ready",
                sources={"pyproject.toml": release.samples.sha(b"")},
            )
        ],
    )
    yield obj
    obj.temp.cleanup()


def test_no_import_unique_consumed_config_and_real_command(active):
    root = active.root
    assert (
        django_recovery.site_variable(root / "src", "portal.settings")
        == "PORTAL_SITE_URL"
    )
    (opt,) = release.options(active)
    assert opt["mode"] == {"PORTAL_DEBUG": "false"} and "src/config.py" in opt["files"]
    REVIEW["release_sources"](root, opt)
    put(root, "docs/deployment.rst", "Deployment\npython src/manage.py build_static\n")
    (other,) = release.options(active)
    assert not other.get("entry")
    REVIEW["release_sources"](root, other)
    with pytest.raises(ValueError):
        REVIEW["release_sources"](root, opt)
    put(root, "src/config.py", CONFIG.replace('bind("env")', 'bind("unused")'))
    assert not release.options(active)
    assert not django_recovery.site_variable(root / "src", "portal.settings")


@pytest.mark.parametrize(
    "key,value",
    [
        (
            "src/portal/settings.py",
            SETTINGS.replace("VITE_DEV_MODE = DEBUG", "VITE_DEV_MODE = True"),
        ),
        ("src/portal/__main__.py", ENTRY.replace("portal.settings", "other.settings")),
        ("docs/deployment.rst", "python -m portal build_static && echo whatever"),
        ("docs/deployment.rst", "python -m portal build_static --no-test"),
        (IMPL, CODE.replace("interactive=False", "interactive=True")),
        (IMPL, CODE.replace("def handle", "def handle_noop")),
        (IMPL, CODE.replace('["npm","ci"]', '["npm","install"]')),
        (IMPL, CODE.replace("call_command", "input")),
        ("src/config.py", CONFIG.replace("PORTAL_DEBUG", "UNKNOWN")),
        ("src/other/management/commands/build_static.py", CODE),
    ],
)
def test_no_proposal_from_configuration_guess_or_ambiguous_commands(active, key, value):
    put(active.root, key, value)
    assert not release.options(active)


@pytest.mark.parametrize(
    "reason",
    [
        "source",
        "base",
        "closed",
        "assembly",
        "inactive",
        "untracked",
        "duplicate",
        "used",
    ],
)
def test_mismatched_assets_or_lease(active, reason):
    record = active.info["dependencies"][0]
    if reason == "source":
        active.info["snapshot"] = "c" * 64
    if reason == "base":
        record["base"] = "f" * 64
    if reason == "closed":
        active.origin = None
    if reason == "assembly":
        active.info["assembly"] = {"enabled": True}
    if reason == "inactive":
        record["status"] = "blocked"
    if reason == "untracked":
        active.project.pop("wheel_toolchain")
    if reason == "duplicate":
        active.info["dependencies"].append(dict(record))
    if reason == "used":
        active.info["release_build"] = {"exit_code": 0}
    assert not release.options(active)


def simulate(active, monkeypatch, defect):
    events = []

    def startup(obj, image, folder, module, release):
        events.append("start")
        assert image == WORKER and folder == "src" and module[1] == "portal.settings"
        assert active.origin in sandbox.MANAGED_ORIGINS and not obj.sessions
        assert obj.root != active.root and (obj.root / IMPL).read_text() == CODE
        if defect == "build":
            raise ValueError("failed")
        obj.origin = SECOND
        sandbox.MANAGED_ORIGINS.add(SECOND)
        obj.sessions = {} if defect == "roles" else {"member": ("x", "new")}
        obj.info.update(
            services=[service(image, "b", ["fixtures", "assets", "serve"])],
            ready=dict(status=200, application="application", probe="/"),
            state=dict(
                framework="django",
                roles=list(obj.sessions),
                asset_mode=dict(vite=defect == "mode", debug=False),
            ),
            release_build=dict(
                log_sha256="a" * 64,
                worker=image,
                command=release["command"],
                exit_code=0,
            ),
        )

    def close(obj):
        events.append(obj.origin)
        sandbox.MANAGED_ORIGINS.discard(obj.origin)
        obj.sessions.clear()
        obj.temp.cleanup()
        return []

    async def choose(model, journal, obs, choices, save):
        journal.append(
            dict(
                observed=obs,
                options=choices,
                state="selected",
                selection=dict(choice=1),
            )
        )
        if defect == "drift":
            put(active.root, IMPL, CODE + "# later\n")
        return choices[0]

    def get(url, **kwargs):
        return httpx.Response(
            200, content=b"<html/>", headers={"content-type": "text/html"}
        )

    def probe(obj):
        assert active.origin in sandbox.MANAGED_ORIGINS
        if defect == "missing_assets":
            raise ValueError("no scripts")
        return dict(
            home="e" * 64,
            assets=[
                dict(
                    path="/build/main.js",
                    content_type="text/javascript",
                    status=200,
                    sha256="c" * 64,
                )
            ],
        )

    monkeypatch.setattr(
        sandbox.Sandbox, "network", lambda self, internal: "inner" if internal else None
    )
    monkeypatch.setattr(sandbox.Sandbox, "close", close)
    monkeypatch.setattr(
        sandbox.Sandbox,
        "liveness",
        lambda obj: [
            dict(service="application", running=defect != "exited", oom=False)
        ],
    )
    monkeypatch.setattr(release.httpx, "get", get)
    monkeypatch.setattr(recovery, "choose", choose)
    monkeypatch.setattr(environments, "launch", startup)
    monkeypatch.setattr(release, "probe", probe)
    pointers = (active.project, active.info, active.issues)
    asyncio.run(release.prepare(active, None, lambda: None))
    assert all(
        a is b for a, b in zip(pointers, (active.project, active.info, active.issues))
    )
    row = active.info["recovery"][0]
    REVIEW["verify_recovery_trial"](active.info, row, row["options"][0])
    return row, events


@pytest.mark.parametrize(
    "defect", ["roles", "mode", "build", "exited", "drift", "missing_assets"]
)
def test_deployment_is_transactional(active, monkeypatch, defect):
    row, events = simulate(active, monkeypatch, defect)
    assert (
        row["state"] == "blocked"
        and ORIGIN not in events
        and sandbox.MANAGED_ORIGINS == {ORIGIN}
    )
    assert active.sessions["member"] == ("a", "old")
    if defect == "drift":
        assert not events
    else:
        assert row["trial"]["state"] == "rolled_back" and len(events) == 2


@pytest.mark.parametrize(
    "bad",
    [
        "same-container",
        "roles",
        "home",
        "no-scripts",
        "mime",
        "snapshot",
        "port",
        "base",
        "no-asset-stage",
    ],
)
def test_swapped_service_replay_rejects_substitutions(active, monkeypatch, bad):
    row, events = simulate(active, monkeypatch, None)
    assert (
        events == ["start", ORIGIN]
        and active.origin == SECOND
        and active.sessions["member"] == ("x", "new")
    )
    assert row["state"] == "verified" and sandbox.MANAGED_ORIGINS == {SECOND}
    env = deepcopy(active.info)
    row = env["recovery"][0]
    t = row["trial"]
    if bad == "same-container":
        env["services"][0]["container"] = "a" * 64
    if bad == "roles":
        t["roles"].clear()
    if bad == "home":
        t["page"]["home"] = "unknown"
    if bad == "no-scripts":
        t["page"]["assets"] = []
    if bad == "mime":
        t["page"]["assets"][0]["content_type"] = "text/html"
    if bad == "snapshot":
        t["snapshot"] = "0" * 64
    if bad == "port":
        row["observed"]["offline_vite_ports"] = [0]
    if bad == "base":
        env["dependencies"][0]["base"] = WORKER
    if bad == "no-asset-stage":
        env["services"][0]["stages"].remove("assets")
    row["result"] = release.digest(t)
    with pytest.raises(ValueError):
        REVIEW["verify_recovery_trial"](env, row, row["options"][0])


def test_probe_skips_foreign_scripts_redirects_and_html(active, monkeypatch):
    seen = []

    def serve(request):
        seen.append(str(request.url))
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<script src="http://localhost:9876/@vite/client"></script><script src="/main.js"></script><script src="/hop.js"></script><script src="/none.js"></script>',
            )
        if request.url.path == "/main.js":
            return httpx.Response(
                200, text="1", headers={"content-type": "application/javascript"}
            )
        if request.url.path == "/hop.js":
            return httpx.Response(302, headers={"location": "https://invalid.example/"})
        return httpx.Response(200, text="no", headers={"content-type": "text/html"})

    Client = httpx.Client
    monkeypatch.setattr(
        release.httpx,
        "Client",
        lambda **kwargs: Client(**kwargs, transport=httpx.MockTransport(serve)),
    )
    response = release.probe(active)
    assert [r["path"] for r in response["assets"]] == ["/main.js"]
    assert len(seen) == 4 and all(v.startswith(ORIGIN + "/") for v in seen)


def test_unrelated_listener_retries_survive_swap(active, monkeypatch):
    retries = [{"startup": [{"stage": "start"}]}, {"startup": [{"stage": "probe"}]}]
    active.info["retired_deployments"] = deepcopy(retries)
    assert REVIEW["replaced_application"](active.info) is None
    row, _ = simulate(active, monkeypatch, None)
    assert row["state"] == "verified"
    saved = active.info["retired_deployments"]
    assert len(saved) == 3 and saved[:2] == retries
    assert REVIEW["replaced_application"](active.info) is saved[-1]
    for broken in [retries, saved + saved[-1:], [saved[-1], *retries], saved + [{}]]:
        with pytest.raises(ValueError):
            REVIEW["replaced_application"](
                dict(active.info, retired_deployments=broken)
            )
    with pytest.raises(ValueError):
        REVIEW["replaced_application"]({"retired_deployments": saved})


def test_whole_recovery_review_distinguishes_assets_and_identity(active, monkeypatch):
    from yanzhen.verifyagent.schema import digest

    row, _ = simulate(active, monkeypatch, None)
    assert row["state"] == "verified"
    env = active.info
    env.pop("onboarding", None)
    row.update(
        call=1,
        binding=digest([row["observed"], row["options"]]),
        instruction="准备并核对发布资源",
    )
    row["input_digest"] = digest(
        {
            "instruction": row["instruction"],
            "observed": row["observed"],
            "options": {"1": row["options"][0]},
        }
    )
    leaf = {
        "task": "restore_environment",
        "status": "completed",
        "request_sent": True,
        "input_digest": row["input_digest"],
    }
    data = {
        "model": {
            "calls": [
                {
                    "task": "restore_environment",
                    "status": "completed",
                    "runtime": {"framework": "openjiuwen"},
                    "input_digest": row["input_digest"],
                    "underlying_call": leaf,
                }
            ]
        },
        "design_review": [
            {"metadata": leaf, "unvalidated_model_candidate": row["selection"]}
        ],
    }
    plan = {
        "automation": {"environment": env, "deployment_protocol": 2, "preparation": {}},
        "project": {"source_sha256": env["snapshot"]},
    }
    verify = REVIEW["verify_recovery"]
    verify(data, plan)
    for key in ("binding", "result", "trial"):
        bad = deepcopy(plan)
        changed = bad["automation"]["environment"]
        changed["onboarding"] = {"state": "verified"}
        changed["recovery"][0].pop(key)
        with pytest.raises((KeyError, ValueError)):
            verify(data, bad)
