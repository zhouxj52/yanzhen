"""Witness a known signal from an independent viewer; never promote infrastructure to product acceptance."""

import asyncio
from copy import deepcopy
import io
import json
import runpy
from types import SimpleNamespace

import pytest
from PIL import Image

from yanzhen.acceptanything import stream_trial as trial
from yanzhen.acceptanything.workflow import independent_checks
from yanzhen.verifyagent.schema import digest

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
key = "jest-example"
snapshot = "b" * 64
host = "1" * 64
worker = "2" * 64
image = "sha256:" + "3" * 64
description = "Use RTMP to broadcast a live stream to the server."
viewer = "The web player allows an audience to watch video."
selection = dict(
    choice=1,
    title="验证直播信号",
    expectation="观众端依次看到两段信号",
    counterexample="顺序颠倒或停留在第一个信号",
    viewer="anonymous",
)


@pytest.fixture
def sample(tmp_path):
    (tmp_path / "README.md").write_text(description + "\n" + viewer + "\n")
    project = dict(
        local_suites={
            key: dict(
                runner=key,
                image=image,
                snapshot=snapshot,
                port=6124,
                probe="/health",
                media=dict(transport="rtmp"),
            )
        },
        source_sha256=snapshot,
    )
    discovery = dict(
        documents=["README.md"],
        obligations=[
            dict(
                id="ref", origin="semantic", text=description, line=1, path="README.md"
            )
        ],
        blueprints=[dict(id="draft", refs=["ref"])],
    )

    class Model:
        max_calls = 0
        calls = []

        async def complete(self, task, body, schema):
            return schema.model_validate(selection)

    job = SimpleNamespace(
        project=project,
        target=object(),
        sandbox=SimpleNamespace(root=tmp_path),
        scope=SimpleNamespace(report=discovery),
        flow_model=Model(),
        state={"automation": {}},
        check_lease=lambda: None,
    )
    asyncio.run(trial.plan(job, lambda: None))
    a = job.state["automation"]
    a["discovery"] = discovery
    a["environment"] = dict(
        services=[dict(image=image, port=6124, container=host, name="service")],
        ready={"application": "service"},
    )
    plan = dict(project=project, automation=a)
    row = a["broadcast"]
    meta = dict(status="completed", request_sent=True, input_digest=row["input_digest"])
    call = dict(
        task="broadcast_journey",
        status="completed",
        input_digest=row["input_digest"],
        runtime={"framework": "openjiuwen"},
        underlying_call=meta,
    )
    state = dict(
        plan=plan,
        model={"calls": [call]},
        design_review=[
            dict(metadata=meta, unvalidated_model_candidate=deepcopy(selection))
        ],
        digest=digest(plan),
        gaps=[],
        approval=dict(approved=True, digest=digest(plan)),
    )
    c = row["contract"]
    colors = c["challenge"]
    rx = dict(
        parent=state["digest"],
        basis="ref",
        contract=digest(c),
        call=1,
        input_digest=row["input_digest"],
        state="observed",
        verdict="verified",
        events=[],
    )

    def emit(phase, **data):
        rx["events"].append(dict(step=phase, ms=1000 * len(rx["events"]), data=data))

    emit("offline", service=host, response="a" * 64, probe="/health", online=False)
    emit(
        "publish",
        ident=worker,
        service=host,
        command_digest=digest(trial.command(colors, "private")[:-1]),
        image=image,
        tool="ffmpeg",
        synthetic=True,
        isolated=True,
    )
    emit("online", online=True, response="b" * 64, probe="/health")
    emit("viewer", browser="123.0", path="/", status=200, role="anonymous")
    for n, stage in enumerate(("playback", "change")):
        grid = pixels(colors[n])
        emit(
            stage,
            index=n,
            frames=[
                dict(
                    frame=digest(grid),
                    playing=True,
                    width=640,
                    height=360,
                    elapsed_ms=ms,
                    time_ms=ms,
                    samples=deepcopy(grid),
                    media=dict(status=200, resource="f" * 64),
                )
                for ms in (1000 + n * 30000, 1700 + n * 30000)
            ],
        )
    emit("viewer_summary", resources=7, matched=2, probes=33)
    emit("stop", ident=worker, removed=True)
    emit("offline_again", online=False, response="a" * 64, probe="/health")
    rx["chain"] = digest(rx["events"])
    state["broadcast_result"] = rx
    return job, state


def pixels(mark):
    img = Image.new("RGB", (640, 360))
    for i, c in enumerate(mark):
        x, y = (i % 2) * 320, (i // 2) * 180
        img.paste(trial.PALETTE[c], (x, y, x + 320, y + 180))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return trial.pixels(buf.getvalue())


def check(s):
    review["verify_broadcast"](s, s["plan"])


def test_witnessed(sample):
    job, s = sample
    check(s)
    option = s["plan"]["automation"]["broadcast"]["options"][0]
    assert [r["line"] for r in option["basis"]] == [1, 2]
    assert option["drafts"] == ["draft"]
    assert independent_checks(s["plan"]["automation"])
    assert not independent_checks({"broadcast": {"options": [option]}})
    assert "private" not in json.dumps(s)
    assert (
        trial.summary(s["broadcast_result"])["scope"] == "single_viewer_ordered_frames"
    )
    assert review["prior_business"](s, s["plan"])[0] == trial.summary(
        s["broadcast_result"]
    )


@pytest.mark.parametrize(
    "case",
    [
        "drop",
        "order",
        "source",
        "offline",
        "publish",
        "same",
        "stale",
        "pixel",
        "duplicate",
        "status",
        "time",
        "flags",
        "initial",
        "cross",
        "hash",
        "type",
        "video",
        "summary",
        "detach",
        "swapped",
        "declined",
        "bypass",
        "wrong_stage",
        "no_cleanup",
    ],
)
def test_fresh_digests_do_not_fool_review(sample, case):
    _, s = sample
    trialdata = s["broadcast_result"]
    plan = s["plan"]["automation"]["broadcast"]
    events = trialdata["events"]
    data = {i["step"]: i["data"] for i in events}
    f = data["change"]["frames"][0]
    if case == "drop":
        events.pop(2)
    if case == "order":
        events[1], events[2] = events[2], events[1]
    if case == "source":
        s["plan"]["automation"]["discovery"]["obligations"][0]["text"] = "unknown"
    if case == "offline":
        data["offline"]["online"] = True
    if case == "publish":
        data["publish"]["isolated"] = False
    if case == "same":
        data["publish"]["ident"] = host
    if case == "stale":
        data["change"]["frames"] = data["playback"]["frames"]
    if case == "pixel":
        f["samples"][4] = [0, 0, 0]
    if case == "duplicate":
        events.append(deepcopy(events[-1]))
    if case == "status":
        f["media"]["status"] = 404
    if case == "time":
        f["time_ms"] = 1
    if case == "flags":
        data["stop"]["removed"] = False
    if case == "initial":
        data["viewer"]["role"] = "owner"
    if case == "cross":
        data["offline"]["service"] = worker
    if case == "hash":
        data["publish"]["command_digest"] = "c" * 64
    if case == "type":
        data["playback"]["index"] = False
    if case == "video":
        f["playing"] = False
    if case == "summary":
        data["viewer_summary"]["matched"] = 1
    if case == "detach":
        trialdata["parent"] = "x"
    if case == "swapped":
        plan["contract"]["challenge"].reverse()
    if case == "declined":
        plan["selection"]["choice"] = 0
    if case == "bypass":
        plan["call"] = 0
    if case == "wrong_stage":
        events[3]["step"] = "publish"
    if case == "no_cleanup":
        events.pop()
    trialdata["chain"] = digest(events)
    trialdata["contract"] = digest(plan["contract"])
    with pytest.raises(ValueError):
        check(s)


def test_interruption_keeps_evidence(sample):
    _, s = sample
    r = s["broadcast_result"]
    r.update(state="blocked", verdict="inconclusive", error="TimeoutError")
    r["events"] = r["events"][:3] + r["events"][-2:]
    r["chain"] = digest(r["events"])
    s["gaps"] = [dict(source="broadcast")]
    check(s)
    r.update(verdict="verified", state="observed")
    with pytest.raises(ValueError):
        check(s)


def test_confirmed_without_document_is_not_an_acceptance(sample):
    job, _ = sample
    discovery = job.scope.report
    discovery["obligations"][0]["text"] = "RTMP stream unsupported."
    assert not trial.catalog(job.sandbox.root, job.project, discovery)
    discovery["obligations"][0].update(text=description, origin="implementation")
    assert not trial.catalog(job.sandbox.root, job.project, discovery)


def test_prerequisites_never_create_claims(sample):
    job, _ = sample
    root = job.sandbox.root
    (root / "README.md").write_text("A different description.")
    assert not trial.catalog(root, job.project, job.scope.report)
    assert not trial.catalog(root, {}, job.scope.report)


def test_private_config_not_transmitted(sample):
    job, _ = sample
    txt = job.sandbox.root / "README.md"
    txt.write_text(
        "\n".join(
            [
                description,
                "~~~",
                viewer,
                "~~~",
                "  https://host.invalid " + viewer,
                "    " + viewer,
            ]
        )
    )
    test = trial.catalog(job.sandbox.root, job.project, job.scope.report)[0]
    assert len(test["basis"]) == 1
    assert "invalid" not in str(test)


def test_randomized_markers():
    for _ in range(20):
        first, second = trial.challenge()
        assert all(x != y for x, y in zip(first, second))
        assert trial.recognizes(pixels(first), first)
        assert not trial.recognizes(pixels(first), second)
        assert not trial.recognizes([[0, 0, 0]] * 16, first)


@pytest.mark.parametrize(
    "url,method,accepted",
    [
        ("/video", "GET", True),
        ("/video", "POST", False),
        (":123/path", "GET", False),
        ("@external.invalid/", "GET", False),
        ("/media", "HEAD", True),
    ],
)
def test_loopback(url, method, accepted):
    origin = "http://127.0.0.1:19990"
    req = SimpleNamespace(
        url=origin + url, method=method, resource_type="media", redirected_from=None
    )
    assert trial.safe_request(req, origin) == accepted
    req.redirected_from = req
    assert not trial.safe_request(req, origin)


def test_no_replay(sample):
    job, s = sample
    job.state = s
    with pytest.raises(ValueError):
        asyncio.run(trial.run(job, lambda: None))
