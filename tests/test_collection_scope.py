import runpy
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything.response_scope import whole_collection
from yanzhen.verifyagent.collection_scope import pagination
from yanzhen.verifyagent.pointers import count_rows

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
RULE = {"field": "name", "marker": "qa-1234567890123456"}
PROBE = {"pointer": "/body/items", "row_count": RULE}
V1 = {"x-pagination-total-pages": "1", "x-pagination-result-count": "1"}


def verify(info, extra, accept):
    data = dict(
        method="GET",
        status=200,
        list_totals=info,
        body={"items": [{"name": "other"}], **extra},
    )
    live = SimpleNamespace(pointer=PROBE["pointer"], row_count=SimpleNamespace(**RULE))
    for fn in [
        lambda: count_rows(data, live),
        lambda: REVIEW["count_evidence"](data, PROBE, {"row_count": RULE}),
    ]:
        if not accept:
            with pytest.raises(ValueError):
                fn()
        else:
            assert fn() == 0


@pytest.mark.parametrize(
    "info",
    [
        {**V1, "x-pagination-total-pages": "4"},
        {"X-Pagination-Result-Count": "1"},
        {"X-Pagination-Total-Pages": "1"},
        {"x-wp-total": "6"},
        {"X-TOTAL-PAGES": "0"},
        {"X-Total": "1", "X-Total-Count": "2"},
    ],
)
def test_metadata_inconsistent(info):
    verify(pagination(info), {}, False)
    with pytest.raises(ValueError):
        whole_collection([{"x": 1}], info)


@pytest.mark.parametrize(
    "info",
    [
        {"link": "before"},
        {"x-next-page": ""},
        {"x-pagination-total-pages": "1, 1"},
        {"X-Total-Count": "2" * 21},
        {"Content-Range": "rows 0-4/*"},
        {"X-Has-More": "true"},
        {"X-Pagination-Next": "opaque"},
        {"x-page": "2"},
        {"X-Continuation": "value"},
    ],
)
def test_no_unresolved_header_is_admitted(info):
    with pytest.raises(ValueError):
        pagination(info)
    with pytest.raises(ValueError):
        whole_collection([], info)


@pytest.mark.parametrize(
    "extra",
    [
        {"page": 2, "count": 1},
        {"total_pages": 3},
        {"page": 1},
        {"offset": 1, "total": 1},
        {"page_size": 1},
        {"previous": "/a"},
        {"hasNext": 0},
        {"total_pages": True},
        {"isTruncated": True},
        {"total_pages": 1, "totalPages": 2},
        {"items_per_page": 2, "cursor": "more"},
        {"page_info": {"next": "/a"}},
        {"limit": False, "total": 1},
        {"totalCount": 2},
    ],
)
def test_no_negative_proof_from_page(extra):
    verify({}, extra, False)


def test_one_page_empty_and_precisely_one():
    assert whole_collection(
        [], {"X-Pagination-Total-Pages": "0", "X-Pagination-Result-Count": "0"}
    )[1]["http_totals"] == [0]
    assert whole_collection([{}], V1)[1]["http_totals"] == [1]
    verify(pagination(V1), {"limit": 5, "total": 1, "page": 1, "previous": None}, True)
    verify(
        pagination({"X-Total-Pages": "1"}), {"totalPages": 1, "hasNext": False}, True
    )
    for info in [{"x-total": True}, {"x-total": -1}, {"x-total": 1.0}, {"bad": 1}]:
        verify(info, {}, False)
