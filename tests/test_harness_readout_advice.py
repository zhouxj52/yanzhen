"""Suggestions can neither change the requested field nor stand in for a result."""

import copy
import test_harness_get_shape as guest
from test_harness_business_v4 import packet, plan
from yanzhen.acceptanything import harness_journeys as jobs
from yanzhen.acceptanything import harness_proof as proof

synthetic = guest.synthetic


def test_only_the_unambiguous_same_field_is_shown(synthetic):
    obs, _, raw = synthetic("result.get('output')")
    spec = proof.bind(plan(raw), packet(), version=4)
    original = copy.deepcopy(obs)
    hint = jobs.readout_hint(spec, obs)
    assert hint == dict(
        output="value", before="result.get('output')", after="result.result['output']"
    )
    assert obs == original and "private_value" not in str(hint)
    fixed = plan(raw.replace(hint["before"], hint["after"]))
    assert (
        proof.bind(fixed, packet(), spec, version=4, observation=obs)["checks"]
        == spec["checks"]
    )
    assert proof.assess(spec, obs, packet())["verdict"] == "blocked"
    assert not jobs.readout_hint(spec, dict(obs, value={"value": None}))
    assert not jobs.readout_hint(dict(spec, protocol=3), obs)
    ambiguous = copy.deepcopy(obs)
    ambiguous["usage_shape"]["shape"]["fields"]["extra"] = copy.deepcopy(
        ambiguous["usage_shape"]["shape"]["fields"]["result"]
    )
    assert not jobs.readout_hint(spec, ambiguous)
    other = copy.deepcopy(obs)
    other["usage_shape"]["missing_get"] = "another_field"
    assert not jobs.readout_hint(spec, other)


def test_missing_field_is_not_null_or_a_confirmed_project_failure():
    p = packet()
    spec = proof.bind(
        plan("from sample import read\nx=read()\n{'value': x.get('output')}"),
        p,
        version=4,
    )
    obs = dict(error="MissingReadout", missing_readouts=[dict(line=3, output="value")])
    a = dict(spec=spec, observed=obs, **proof.assess(spec, obs, p))
    prompt = jobs.review_body(p, a, {1})
    assert a["verdict"] == "blocked"
    assert prompt["missing_readouts"] == obs["missing_readouts"]
    assert "same_field_repair" not in prompt
    assert proof.final(a, dict(action="accept", reason="ok"), version=4) == "blocked"
