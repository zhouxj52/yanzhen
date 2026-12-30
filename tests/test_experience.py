import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from yanzhen.acceptanything.experience import Request, contrast_rows, instantiate
from yanzhen.acceptanything.journey import ContrastJourney, bind_challenges
from yanzhen.settings import model_config


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org/v1",
        "http://localhost:8080/v1",
        "http://127.0.0.1/v1",
        "http://127.0.0.1:80/v1?x",
        "http://user@127.0.0.1:80/v1",
    ],
)
def test_no_remote_provider(monkeypatch, url):
    monkeypatch.setenv("YZ_LOCAL_URL", url)
    with pytest.raises(ValueError):
        model_config("local")


def test_profile_is_a_template():
    profile = json.loads(
        (Path(__file__).parents[1] / "examples/handover/profile.json").read_text()
    )
    for value in ("西馆入库", "冬季借用单 204"):
        text, catalog = instantiate(profile, value)
        assert value in text and "$input" not in str(catalog)
        assert value not in str(profile)
        assert any(c["expected"] == value for c in catalog["checks"])
    for invalid in [" a", "a\n", "<title>", "$input", *profile["reserved"]]:
        with pytest.raises(ValueError):
            instantiate(profile, invalid)


def test_cannot_supply_plan():
    with pytest.raises(ValidationError):
        Request(version="one", value="a", authorized=True, steps=["approve"])


def case(observed, check="stock"):
    return ContrastJourney(
        requirement="req-1",
        title="库存扣减后重新读回",
        steps=["query"],
        counterexample="库存仍保留原数量",
        challenges=[{"check": check, "observed": observed}],
    )


def test_alternative_cannot_replace_criterion():
    checks = [SimpleNamespace(probe=SimpleNamespace(id="stock"), expected=0)]
    assert bind_challenges(case(2), checks)[0]["observed"] == 2
    for bad in [case(0), case(False), case("2"), case(1, "unknown")]:
        with pytest.raises(ValueError):
            bind_challenges(bad, checks)


@pytest.mark.parametrize(
    "actual,verdict,proof,integrity,label",
    [
        (1, "fail", ["e"], True, "已复现"),
        (True, "fail", ["e"], True, "其他偏差"),
        (0, "pass", ["e"], True, "未出现"),
        (2, "fail", ["e"], True, "其他偏差"),
        (1, "error", ["e"], True, "未核实"),
        (1, "fail", [], True, "未核实"),
        (1, "fail", ["e"], False, "未核实"),
    ],
)
def test_observation_labels(actual, verdict, proof, integrity, label):
    state = {
        "plan": {"challenges": {"req-1": [{"check": "stock", "observed": 1}]}},
        "integrity": integrity,
        "results": [
            {
                "contract_id": "req-1",
                "assertions": [
                    {
                        "assertion_id": "stock",
                        "actual": actual,
                        "verdict": verdict,
                        "evidence_ids": proof,
                    }
                ],
            }
        ],
    }
    assert contrast_rows(state)[0]["status"] == label
