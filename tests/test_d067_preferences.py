"""The agent never gets selectors, cookie values or arbitrary POST parameters."""

from copy import deepcopy
from types import SimpleNamespace

import pytest
from yanzhen.acceptanything import preferences as subject

PATH = "/fr/setup/appearance"
URL = "http://127.0.0.1:8199" + PATH


def form():
    return [
        dict(type="select-one", name="user[theme]", value="night", label=""),
        dict(type="hidden", name="_csrf", value="opaque", label=""),
        dict(type="submit", name="", value="", label="Continue"),
    ]


def req(**changes):
    defaults = dict(
        url=URL,
        method="POST",
        resource_type="document",
        frame=123,
        is_navigation_request=lambda: True,
        post_data="user%5Btheme%5D=night&_csrf=opaque",
        headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
    )
    return SimpleNamespace(**{**defaults, **changes})


def test_candidate_discloses_only_categories():
    option, fields = subject.candidate(PATH, form())
    assert option["preferences"] == ["theme"]
    assert "opaque" not in str(option) and "night" not in str(option)
    assert fields == {"user[theme]": "night", "_csrf": "opaque"}


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/me/profile",
        "/admin/setup/appearance",
        "/wizard/profile/next",
        "/wizard/reset",
        "/setup/../profile",
        "//setup/locale",
        "/login",
        "/en/wizard/preferences?post=true",
        "https://outside.test/setup/locale",
    ],
)
def test_disallow_wrong_scope(path):
    assert not subject.candidate(path, form())


@pytest.mark.parametrize(
    "key,value",
    [
        ("name", "role"),
        ("name", "user[admin]"),
        ("name", "billing[theme]"),
        ("name", "form[terms]"),
        ("name", "name"),
        ("value", ""),
        ("value", "one\ntwo"),
        ("type", "text"),
        ("type", "select-multiple"),
        ("type", "checkbox"),
    ],
)
def test_unrelated_fields_never_authorize_a_write(key, value):
    row = form()
    row[0][key] = value
    assert not subject.candidate(PATH, row)
    assert not subject.candidate(PATH, form() + [row[0]])


def test_no_prefilled_input_or_implicit_consent():
    row = form()
    assert not subject.candidate(PATH, row[1:])
    assert not subject.candidate(PATH, [row[0], row[2]])
    assert not subject.candidate(PATH, row + [row[-1]])
    for label in ("I agree", "Accept", "Buy", "Send", "Install", "Approve"):
        case = deepcopy(row)
        case[-1]["label"] = label
        assert not subject.candidate(PATH, case)
    for name in (
        "_method",
        "user[organization]",
        "role",
        "redirect",
        "sso",
        "invitation",
        "profile[password]",
    ):
        assert not subject.candidate(PATH, row + [dict(row[1], name=name)])


@pytest.mark.parametrize(
    "changes",
    [
        {"method": "GET"},
        {"method": "PUT"},
        {"frame": 1},
        {"resource_type": "fetch"},
        {"headers": {"content-type": "application/json"}},
        {"is_navigation_request": lambda: False},
        {"url": URL + "?again=1"},
        {"url": URL.replace("8199", "8198")},
        {"post_data": ""},
        {"post_data": "user[theme]=light&_csrf=opaque"},
        {"post_data": "user[theme]=night&_csrf=opaque&role=viewer"},
        {"post_data": "user[theme]=night&_csrf=opaque&_csrf=opaque"},
        {"post_data": "user[theme]=night&_csrf=broken"},
        {"post_data": "user[theme]=night&_csrf=opaque&invalid"},
    ],
)
def test_single_use_authority_is_bound_to_exact_submission(changes):
    _, fields = subject.candidate(PATH, form())
    permit = dict(url=URL, fields=fields, frame=123)
    assert not subject.authorizes(permit, req(**changes))
    assert "sent" not in permit
    assert subject.authorizes(permit, req())
    assert not subject.authorizes(permit, req())
