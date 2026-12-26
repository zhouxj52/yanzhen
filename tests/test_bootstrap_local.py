"""Local bootstrap navigation policy. No browser or service is started."""

import pytest

from yanzhen.acceptanything.bootstrap import local

ORIGIN = "http://127.0.0.1:31415"


@pytest.mark.parametrize(
    "url",
    [
        "/login?next=%2Fadmin",
        "/accounts/login/?next=%2fadmin%2f",
        "/sign-in?continue=%2F",
        "/auth/login.php?lang=zh-CN&redirect_to=%2Fconsole%2Fprojects-2%2F",
        ORIGIN + "/login?returnUrl=%2Freports%2Fv1.2",
        "login?return_to=/workspace",
        "/static/asset.css?v=123",
        "/?q=hello%20world",
        "/api/results?next=page2",
        "/socket.io/?EIO=4&transport=polling&t=abc",
    ],
)
def test_same_origin_login_continuation(url):
    assert local(ORIGIN, url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:31416/login?next=%2Fadmin",
        "https://127.0.0.1:31415/login?next=%2Fadmin",
        "http://user@127.0.0.1:31415/login?next=%2Fadmin",
        "//example.invalid/login?next=%2Fadmin",
        "///example.invalid/login?next=%2Fadmin",
        "http://[",
        "/login%2F?next=%2Fadmin",
        "/%64elete/login?next=%2Fadmin",
        "/delete/?next=%2Fadmin",
        "/login#%2Fadmin",
        "/dashboard?next=%2Fadmin",
        "/login?file=%2Fadmin",
        "/login?file=%252Fadmin",
        "/login?next=%2Fadmin&file=%2Fadmin",
        "/login?next=%2Fadmin&returnTo=%2Fa",
        "/login?next=%2Fadmin&NEXT=%2Fa",
        "/login?ne%78t=%2Fadmin",
        "/login?next[]=%2Fadmin",
        "/login?next=%2Fadmin&target=https://example.invalid",
        "/login?next=%2Fadmin&lang=zh&lang=en",
        "/login?next=%2Fadmin&",
        "/login?next=%2Fadmin;redirect=//example.invalid",
        "/login?next=%2Fadmin#//example.invalid",
    ],
)
def test_nonlocal_ambiguous_or_unrelated_parameters_stay_blocked(url):
    assert not local(ORIGIN, url)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "admin",
        "//example.invalid",
        "https://example.invalid",
        "http%3A%2F%2Fexample.invalid",
        "%2F%2Fexample.invalid",
        "%2f/example.invalid",
        "%2f%5cexample.invalid",
        "%252fadmin",
        "%2Fadmin%252Fbilling",
        "%2F..%2Fadmin",
        "%2F%2E%2e%2Fadmin",
        "%2Fadmin%2F.%2Fx",
        "%2Fdelete",
        "/remove/item",
        "%2Fadmin%2Freset-password",
        "%2F%64elete",
        "%2Fbilling%2Fcard",
        "%2Foauth%2Fauthorize",
        "%2Fadmin%0d%0a",
        "%2Fadmin%00",
        "%2Fadmin%",
        "%2Fadmin%3Fnext%3Dhttps%3A%2F%2Fexample.invalid",
        "%2Fadmin?next=//example.invalid",
        "%2Fadmin%26redirect%3D%2F%2Fexample.invalid",
        "%2Fadmin%23fragment",
    ],
)
def test_continuation_is_a_single_safe_rooted_path(value):
    assert not local(ORIGIN, "/login?next=" + value)


def test_only_observed_parameterless_entry_can_be_reopened():
    from yanzhen.acceptanything.bootstrap import landing_path
    from yanzhen.acceptanything.interactive import candidates

    origin = "http://127.0.0.1:33333"
    assert landing_path(origin, origin + "/admin") == "/admin"
    for suffix in ("/admin/login", "/dashboard?session=123", "/delete", "/admin/roles", "/admin/../settings", "/logout", "/admin#token"):
        assert landing_path(origin, origin + suffix) == "/"
    assert landing_path(origin, "http://other.invalid/private") == "/"
    links = "".join(f'<a href="{href}">View</a>' for href in ("/admin/reports", "/admin/config", "/admin/users", "/admin/logout", "/admin/export", "/admin/delete", "/admin2/jobs"))
    assert not candidates(links, origin)
    assert [c["path"] for c in candidates(links, origin, verified_entry="/admin")] == ["/admin/reports"]
