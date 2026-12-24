"""Child modules must establish their own link to a parent container."""

import json
from types import SimpleNamespace
import pytest
from yanzhen.acceptanything.runtime import go_container_root
from yanzhen.acceptanything.service_bindings import go_local_password


def prepare(root):
    module = root / "api"
    entry = module / "cmd" / "ledger"
    entry.mkdir(parents=True)
    (entry / "main.go").write_text("package main\nfunc main() {}\n")
    (module / "go.mod").write_text("module example.org/ledger\n")
    (module / "config.go").write_text('password := os.Getenv("LEDGER_PASSWORD")')
    (root / ".env.example").write_text("LEDGER_PASSWORD=sample\n")
    (root / "Dockerfile").write_text(
        'FROM scratch\nEXPOSE 8111\nHEALTHCHECK --timeout=4s \\\n  CMD curl localhost\nCMD ["./ledger"]\n'
    )
    return module, entry, SimpleNamespace(root=root, fixture=None, info={})


def test_single_nested_module(tmp_path):
    m, e, s = prepare(tmp_path)
    origin = go_container_root(tmp_path, m, [e])
    assert origin == tmp_path
    p = go_local_password(s, m, origin)
    k = p["LEDGER_PASSWORD"]
    assert k != "sample" and len(k) > 16 and k not in json.dumps(s.info)
    assert not s.info["ephemeral_password"]["authenticated"]
    assert go_local_password(s, m, origin) != p
    assert go_container_root(tmp_path, m, [e, e]) == m
    (m / "Dockerfile").write_text("FROM scratch")
    assert go_container_root(tmp_path, m, [e]) == m


@pytest.mark.parametrize(
    "change",
    [
        "nested",
        "other",
        "mismatch",
        "shell",
        "another",
        "entry",
        "ambiguous",
        "privileged",
        "tcpudp",
        "stage",
    ],
)
def test_go_refuses_to_guess(tmp_path, change):
    m, e, s = prepare(tmp_path)
    d = tmp_path / "Dockerfile"
    if change == "nested":
        (tmp_path / "go.mod").write_text("module root\n")
    elif change == "other":
        (tmp_path / "Containerfile").write_text("FROM scratch\n")
    elif change == "mismatch":
        (m / "go.mod").write_text("module org/server\n")
    elif change == "shell":
        d.write_text("FROM scratch\nEXPOSE 8111\nCMD ./ledger\n")
    elif change == "another":
        d.write_text(d.read_text().replace("./ledger", "./other"))
    elif change == "entry":
        d.write_text(d.read_text() + 'ENTRYPOINT ["./ledger"]\n')
    elif change == "ambiguous":
        d.write_text(d.read_text() + "EXPOSE 8010\n")
    elif change == "privileged":
        d.write_text(d.read_text().replace("8111", "80"))
    elif change == "tcpudp":
        d.write_text(d.read_text().replace("8111", "8111 8111/udp"))
    elif change == "stage":
        d.write_text("FROM scratch AS x\n" + d.read_text())
    assert go_container_root(tmp_path, m, [e]) == m


@pytest.mark.parametrize(
    "change",
    [
        "test",
        "other",
        "comment",
        "name",
        "binding",
        "repeat",
        "identity",
        "multiple",
        "inherited",
    ],
)
def test_password_requires_explicit_cross_check(tmp_path, change):
    m, e, s = prepare(tmp_path)
    c = m / "config.go"
    f = tmp_path / ".env.example"
    if change == "test":
        c.rename(c.with_name("config_test.go"))
    elif change == "other":
        c.write_text('pwd := os.Getenv("SERVICE_PASSWORD")')
    elif change == "comment":
        c.write_text("// " + c.read_text())
    elif change == "name":
        c.write_text('db := os.Getenv("LEDGER_PASSWORD")')
    elif change == "binding":
        f.write_text("PASSWORD=sample\n")
    elif change == "repeat":
        c.write_text((c.read_text() + "\n") * 2)
    elif change == "identity":
        s.fixture = {"account": "admin"}
    elif change == "multiple":
        f.write_text(f.read_text() + "DB_PASSWORD=sample\n")
    elif change == "inherited":
        s.root = m
    assert go_local_password(s, m, tmp_path) == {}
    assert s.info == {}
