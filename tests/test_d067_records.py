"""Cross-role controls must follow a *real* new object, not a guessed path."""

from copy import deepcopy
import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import role_fixture as rf, related_records as records

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
origin = "http://127.0.0.1:54321"
marker = "qa-0123456789012345"
path = "/projects/" + marker
trail = dict(parent="R9", arrived=2, path=path + "/draft/36")


def input_field(name, type, value="", **kw):
    item = dict(
        name=name,
        type=type,
        value=value,
        min=-1,
        max=-1,
        visible=True,
        checked=False,
        disabled=False,
        shown=True,
        label="",
    )
    item.update(**kw)
    return item


def signup(group=False):
    body = [input_field("_token", "hidden", "temporary"), input_field("name", "text")]
    if group:
        body += [
            input_field("permissions[document-view-all]", "checkbox", "1"),
            input_field("permissions[account-view-all]", "checkbox", "1"),
            input_field("permissions[document-edit-all]", "checkbox", "1"),
        ]
    else:
        body += [
            input_field("email", "email"),
            input_field("roles[0]", "hidden", "0"),
            input_field("roles[1]", "checkbox", "1", label="Owner"),
            input_field("roles[2]", "checkbox", "2", label="Viewer"),
            input_field("send_invite", "hidden", "false"),
            input_field("", "checkbox", label="Send invite"),
            input_field("password", "password"),
        ]
    body.append(input_field("", "submit"))
    url = origin + ("/admin/roles/new" if group else "/admin/users/add")
    return dict(method="post", action=url, enc=rf.ENCODING, plain=True, controls=body)


def test_member_shape_is_minimal_and_read_permission_must_have_basis():
    member, grant = signup(), signup(True)
    subject, group = (
        rf.plan(member, member["action"]),
        rf.plan(grant, grant["action"], True),
    )
    assert group["permissions"] == ["permissions[document-view-all]"]
    assert subject["readers"] == ["roles[2]"]
    source = dict(blueprint="line", basis=["Documents can be read by a group"])
    opts = rf.options(subject, group, [source])
    assert [opt["strategy"] for opt in opts] == ["paired_read", "existing_reader"]
    assert opts[0]["permission"] == "permissions[document-view-all]"
    assert "temporary" not in str(opts)
    source["basis"] = ["A table is empty."]
    assert len(rf.options(subject, group, [source])) == 1
    data, _ = rf.payload(member, subject, rf.synthetic(), "roles[2]")
    assert ["roles[2]", "2"] in data and ["roles[1]", "1"] not in data
    assert ["send_invite", "false"] in data


@pytest.mark.parametrize(
    "update",
    [
        lambda f: f.update(action=origin + "/roles/update"),
        lambda f: f.update(enc="text/plain"),
        lambda f: f.update(plain=False),
        lambda f: f["controls"][3].update(value="1"),
        lambda f: f["controls"][4].update(checked=True),
        lambda f: f["controls"][5].update(value="1"),
        lambda f: f["controls"][6].update(value="true"),
        lambda f: f["controls"][7].update(checked=True),
        lambda f: f["controls"][8].update(disabled=True),
        lambda f: f["controls"][8].update(value="stale"),
        lambda f: f["controls"].append(input_field("_method", "hidden", "DELETE")),
        lambda f: f["controls"].append(input_field("", "submit")),
        lambda f: f["controls"].append(input_field("role_id", "hidden", "0")),
    ],
)
def test_non_blank_or_ambiguous_member_form_rejected(update):
    form = signup()
    update(form)
    with pytest.raises(ValueError):
        rf.plan(form, origin + "/admin/users/add")


def test_role_group_rejects_initial_privilege_and_extra_fields():
    form = signup(True)
    form["controls"][3]["checked"] = True
    with pytest.raises(ValueError):
        rf.plan(form, form["action"], True)
    form = signup(True)
    form["controls"].append(input_field("admin", "hidden", "1"))
    with pytest.raises(ValueError):
        rf.plan(form, form["action"], True)


def test_one_exact_navigation_in_right_frame_only():
    permit = dict(
        frame=object(),
        url=origin + "/users/new",
        sent=False,
        pairs=[["send_invite", "false"]],
    )
    request = SimpleNamespace(
        frame=permit["frame"],
        url=permit["url"],
        method="POST",
        redirected_from=None,
        resource_type="document",
        is_navigation_request=lambda: True,
        headers={"content-type": rf.ENCODING},
        post_data_buffer=b"send_invite=true",
    )
    assert not rf.authorizes(permit, request)
    request.post_data_buffer = b"send_invite=false"
    for change in (
        dict(frame=object()),
        dict(url=origin),
        dict(resource_type="xhr"),
        dict(redirected_from=object()),
        dict(post_data_buffer=b"send_invite=false&role=5"),
    ):
        assert not rf.authorizes(permit, SimpleNamespace(**{**vars(request), **change}))
    assert rf.authorizes(permit, request) and not rf.authorizes(permit, request)


def creation():
    return dict(
        action=dict(kind="create", source="blank_form", slot="R9"),
        status="executed",
        marker=marker,
        form_proof=dict(payload_checked=True),
        call=1,
        actor="creator",
        after=dict(path=path, counts={"R9": 1}),
    )


def arrived():
    return dict(
        status="executed",
        action=dict(kind="open", path=path + "/new-entry"),
        before=dict(path=path),
        after=dict(path=trail["path"]),
        actor="creator",
        http=200,
        call=2,
    )


@pytest.mark.parametrize(
    "key, value",
    [
        ("status", "blocked"),
        ("marker", "qa-aaaaaaaaaaaaaaaa"),
        ("form_proof", dict(payload_checked=False)),
        ("after", dict(path="/entries/312", counts={"R9": 1})),
        ("after", dict(path=path, counts={"R9": 0})),
        ("after", dict(path=path + "?confirm=1", counts={"R9": 1})),
        ("after", dict(path="/draft/" + marker, counts={"R9": 1})),
    ],
)
def test_orphan_marker_or_unconfirmed_write_never_confers_access(key, value):
    failed = creation()
    failed[key] = value
    assert not records.anchors([failed])


def test_child_must_follow_actual_navigation_with_same_owner_and_parent():
    prior = [creation(), arrived()]
    anchors = records.anchors(prior)
    assert records.lineage(prior, anchors, "creator") == trail
    assert records.lineage(prior, anchors, "reader") is None
    for update in (
        dict(before={"path": "/"}),
        dict(http=403),
        dict(status="blocked"),
        dict(after={"path": "/entries/draft/36"}),
        dict(action={"kind": "open", "path": path + "/edit"}),
    ):
        assert (
            records.lineage([creation(), {**arrived(), **update}], anchors, "creator")
            is None
        )


def raw_form(marker=None):
    inputs = [
        input_field("_csrf", "hidden", "local-only"),
        input_field("title", "text", marker or "New Entry"),
        input_field("editor", "hidden", "html"),
        input_field("body", "textarea", "<p></p>"),
        input_field("draft_id", "hidden", "36"),
        input_field("notes", "textarea"),
    ]
    return dict(
        inputs=inputs,
        buttons=["Save Entry"],
        pairs=[[x["name"], x["value"]] for x in inputs],
    )


def test_draft_cannot_change_fields_or_origins(monkeypatch):
    monkeypatch.setattr(records, "MANAGED_ORIGINS", {origin})
    pre = records.option(raw_form(), origin, trail)
    assert pre and "local-only" not in str(pre)
    assert pre == records.option(raw_form(marker), origin, trail, marker)
    assert not records.option(raw_form(), origin + ":2", trail)
    for index, bad in [
        (1, "existing title"),
        (2, "external"),
        (3, "<p>saved</p>"),
        (4, "40"),
        (5, "note"),
    ]:
        data = raw_form()
        data["inputs"][index]["value"] = bad
        data["pairs"][index][1] = bad
        assert not records.option(data, origin, trail)
    ambiguous = raw_form()
    ambiguous["pairs"].append(["_method", "PUT"])
    assert not records.option(ambiguous, origin, trail)
    row = arrived()
    candidate = {**pre, "slot": "R10"}
    step = dict(actor="creator", before=row["after"], choices=[candidate])
    check = review["review_related_records"]
    policy = {"record_version": 1, "form_version": 1}
    check(policy, step, [creation(), row])
    for k, v in (("parent", "R11"), ("arrived", 1), ("path", "/objects/draft/36")):
        with pytest.raises((ValueError, KeyError)):
            check(policy, dict(step, choices=[{**candidate, k: v}]), [creation(), row])


@pytest.mark.parametrize(
    "status,count,place,result",
    [
        (200, 1, path, "observed"),
        (200, 0, path, "unverified"),
        (401, 0, path, "refused"),
        (403, 1, path, "unverified"),
        (404, 0, path, "not_found"),
        (403, 0, path, "refused"),
        (200, 1, "/other", "unverified"),
        (200, 0, "/login", "login_required"),
    ],
)
def test_record_read_verdict_and_independent_recheck(status, count, place, result):
    parent = creation()
    refs = records.anchors([parent])
    (option,) = records.links(refs, "/", "reader")
    assert not list(records.links(refs, "/", "creator"))
    view = dict(path=place, counts={"R9": count}, identity_prompt=place == "/login")
    evidence = records.observation(option, status, view)
    assert evidence["state"] == result
    view["record_read"] = evidence
    step = dict(
        status="executed",
        actor="reader",
        before=dict(path="/"),
        after=view,
        choices=[option],
        action=option,
        record_read=evidence,
        http=status,
    )
    policy = dict(record_version=1, form_version=1)
    check = review["review_related_records"]
    check(policy, step, [parent])
    edited = deepcopy(step)
    edited["record_read"]["state"] = "pass"
    with pytest.raises(ValueError):
        check(policy, edited, [parent])
    with pytest.raises(ValueError):
        check({}, step, [parent])


@pytest.mark.parametrize(
    "actual,ok",
    [
        ("body=<p><br></p>", True),
        ("body=<p></p>", True),
        ("body=<p>x</p>", False),
        ("body=<p class='x'></p>", False),
        ("body=&other=1", False),
        ("body=<p></p>&body=<p></p>", False),
        ("body=", False),
        ("name=<p><br></p>", False),
    ],
)
def test_empty_rich_editor_normalization_only(actual, ok):
    request = SimpleNamespace(
        is_navigation_request=lambda: True,
        redirected_from=None,
        headers={"content-type": rf.ENCODING},
        post_data_buffer=actual.encode(),
    )
    assert records.same_submission(request, [["body", "<p></p>"]]) is ok
