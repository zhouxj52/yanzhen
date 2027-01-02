"""PHPUnit peers must be supported by an isolated suite and the same CI job."""

from copy import deepcopy
import runpy
import pytest

from yanzhen.acceptanything.php_test_service import php_test_peer, launch


SUITE = "tests/web.xml"
CI = """jobs:
  http-service:
    steps:
      - run: |
          cp -R "$GITHUB_WORKSPACE" /srv/http
          cp tests/local.ini /srv/http/settings.ini
      - run: phpunit -c tests/web.xml
"""


def fixture(root):
    for name, body in {
        ".github/workflows/test.yaml": CI,
        SUITE: '<phpunit><php><env name="SERVICE" value="http://localhost:8163/"/></php></phpunit>',
        "index.php": '<?php echo file_get_contents("settings.ini");',
        "tests/local.ini": "sample-service",
    }.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(body)


def test_source_binding_and_independent_replay(tmp_path):
    fixture(tmp_path)
    spec = php_test_peer(tmp_path, SUITE)
    assert spec["port"] == 8163
    assert spec["overlays"][0]["dest"] == "settings.ini"
    run = []

    def command(*args, **kwargs):
        from types import SimpleNamespace

        run.append(args)
        return SimpleNamespace(returncode=0, stdout=b"listening")

    item = launch(command, "temp", spec)
    assert run[0][-1] == "/tmp/yz-peer"
    assert run[1][-2:] == ("/tmp/project/tests/local.ini", "/tmp/yz-peer/settings.ini")
    assert all("sudo" not in argv and "sh" not in argv for argv in run)
    key = "phpunit-test"
    proj = {"php_suites": {key: SUITE}, "runners": {key: "image"}}
    report = dict(
        php_test_peer="php-test-peer/v1",
        image="image",
        workdir=".",
        command=[
            "phpunit",
            "--do-not-cache-result",
            "--configuration",
            SUITE,
            "--log-junit",
            "/tmp/result.xml",
        ],
        preparation=[item],
    )
    verify = runpy.run_path(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )["verify_php_peer"]
    verify(proj, key, report, tmp_path)
    for field, invalid in (("ready", "tampered"), ("exit_code", 1), ("command", [])):
        bad = deepcopy(report)
        bad["preparation"][0][field] = invalid
        with pytest.raises(ValueError):
            verify(proj, key, bad, tmp_path)
    (tmp_path / "tests/local.ini").write_text("different")
    with pytest.raises(ValueError):
        verify(proj, key, report, tmp_path)


@pytest.mark.parametrize(
    "line",
    [
        CI.replace("tests/web.xml", "tests/other.xml"),
        CI.replace("cp tests/local.ini", "cp ../local.ini"),
        CI.replace("settings.ini", "../settings.ini"),
        CI.replace(
            "      - run: phpunit", "  second:\n    steps:\n      - run: phpunit"
        ),
        CI.replace("- run: phpunit", "- run: echo phpunit"),
    ],
)
def test_undeclared_peer_cannot_be_inferred(tmp_path, line):
    fixture(tmp_path)
    (tmp_path / ".github/workflows/test.yaml").write_text(line)
    assert php_test_peer(tmp_path, SUITE) is None


def test_local_only_no_query_or_shell(tmp_path):
    fixture(tmp_path)
    xml = tmp_path / SUITE
    original = xml.read_text()
    for value in (
        "remote.invalid",
        "localhost:0",
        "localhost:8888?q=shell",
        "localhost:9100;ls",
    ):
        xml.write_text(original.replace("localhost:8163", value))
        assert php_test_peer(tmp_path, SUITE) is None
    xml.write_text(original)
    (tmp_path / "settings.ini").write_text("keep")
    assert php_test_peer(tmp_path, SUITE) is None
