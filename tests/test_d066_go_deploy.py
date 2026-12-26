"""Exercise the Go deployment planner with no network, checkout, or container."""

import json
from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import bun, go_deploy


def project(root, name="ledger", entry="cmd"):
    d = root / entry
    d.mkdir(exist_ok=True, parents=True)
    (root / "go.mod").write_text(
        f"module example.org/{name}\n\nrequire github.com/jackc/pgx/v5 v5.6.0\n"
    )
    (root / "go.sum").write_text("a")
    (d / "service.go").write_text("""package main
func main() {
    flag.Bool("migrate",false,"")
    flag.String("config","","")
    os.Getenv("TEST_ADMIN_USERNAME")
    os.Getenv("TEST_ADMIN_PASSWORD")
}""")
    (root / "Dockerfile").write_text(
        f'FROM golang\nEXPOSE 7654\nFROM alpine\nEXPOSE 8877/tcp\nCMD ["./{name}"]\n'
    )
    (root / "compose.yaml").write_text(f"""x-private: &credentials
  POSTGRES_USER: &user external-name
  POSTGRES_PASSWORD: &pw external-secret
services:
  sql:
    image: postgres:15-alpine
    environment:
      <<: *credentials
  api:
    depends_on: [sql]
    ports: ["9898:8877"]
    command: ["/bin/sh", "-c", "./{name} --migrate --config '' && ./{name} --config ''"]
    environment:
      DB_HOST: sql
      DB_USER: *user
      DB_PASSWORD: *pw
      DB_DATABASE: production
      DB_PORT: 5432
      TEST_HTTP_ADDR: 0.0.0.0:8877
      TEST_ADMIN_USERNAME: external-name
      TEST_ADMIN_PASSWORD: external-secret
      UNRELATED: private-item
""")
    return SimpleNamespace(
        root=root,
        networks=["isolated"],
        services={},
        fixture=None,
        info={"services": [], "dependencies": []},
        secret="random-db-secret",
        project={"runners": {"undetected": None}, "workdirs": {}},
    )


@pytest.mark.parametrize("entry", [".", "cmd", "cmd/server"])
def test_profile_bound_to_current_module(tmp_path, entry):
    sb = project(tmp_path, entry=entry)
    [row] = go_deploy.alternatives(sb)
    assert row["port"] == 8877 and row["directory"] == "." and row["entry"] == entry
    assert row["provider"] == "sql"
    assert row["database"] == "postgres:15-alpine"
    assert row["bindings"]["DB_USER"] == "user"
    assert row["identity"]["TEST_ADMIN_USERNAME"] == "account"
    assert row["phases"] == [
        {"action": "migrate", "argv": ["--migrate", "--config", ""]},
        {"action": "serve", "argv": ["--config", ""]},
    ]
    encoded = json.dumps(row)
    assert not any(
        word in encoded
        for word in ("external-name", "external-secret", "production", "private-item")
    )
    sb.networks.clear()
    assert go_deploy.alternatives(sb) == []


def test_nested_module_uses_own_evidence_and_excludes_samples(tmp_path):
    sb = project(tmp_path)
    project(tmp_path / "front/service", "notes", "cmd/notes")
    project(tmp_path / "examples/other", "demo")
    project(tmp_path / "vendor/link", "example")
    assert {r["directory"] for r in go_deploy.alternatives(sb)} == {
        ".",
        "front/service",
    }
    (tmp_path / "front/service/compose.yaml").unlink()
    assert [r["directory"] for r in go_deploy.alternatives(sb)] == ["."]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("DB_HOST: sql", "DB_HOST: remote"),
        ("DB_HOST: sql", "DB_HOST: sql\n      db_host: sql"),
        ("DB_HOST: sql", "DB_HOST: sql\n      SECOND_DB_HOST: sql"),
        ("DB_PORT: 5432", "DB_PORT: 7777"),
        ("[sql]", "[sql, cache]"),
        ("9898:8877", "9898:9899"),
        ("postgres:15-alpine", "not-docker.io/postgres:15-alpine"),
        ("postgres:15-alpine", "postgres:latest"),
        ("--migrate", "--upgrade"),
        ("--migrate", "--migrate; exit 0"),
        ("--migrate", "--migrate --migrate"),
        ("--migrate", "--config /tmp/other"),
        ("./ledger", "./alternate"),
        ("./ledger --config", "./ledger --migrate --config"),
        ("services:", "x-cycle: &self [*self]\nservices:"),
        ("services:", "x: !!python/tuple [1,2]\nservices:"),
        (
            "environment:\n      DB_HOST",
            "environment:\n      <<: *credentials\n      DB_HOST",
        ),
    ],
)
def test_invalid_declaration_omitted(tmp_path, old, new):
    sb = project(tmp_path)
    path = tmp_path / "compose.yaml"
    assert old in path.read_text()
    path.write_text(path.read_text().replace(old, new))
    assert go_deploy.alternatives(sb) == []


def test_ambiguous_or_external_entry_refused(tmp_path):
    sb = project(tmp_path)
    (tmp_path / "extra.go").write_text("package main\nfunc main() {}")
    assert go_deploy.alternatives(sb) == []
    (tmp_path / "extra.go").unlink()
    (tmp_path / "cmd/go.mod").write_text("module example.org/other")
    assert go_deploy.alternatives(sb) == []
    (tmp_path / "cmd/go.mod").unlink()
    file = tmp_path / "cmd/service.go"
    file.rename(tmp_path / "external.txt")
    file.symlink_to(tmp_path / "external.txt")
    assert go_deploy.alternatives(sb) == []


def test_modified_selection_is_never_dispatched(tmp_path):
    sb = project(tmp_path)
    [choice] = go_deploy.alternatives(sb)
    with pytest.raises(ValueError):
        go_deploy.launch(sb, dict(choice, entry="../"))
    (tmp_path / "go.sum").write_text("changed")
    with pytest.raises(ValueError):
        go_deploy.launch(sb, choice)


def test_argv_bound_to_fixed_launcher_and_synthetic_env(tmp_path, monkeypatch):
    sb = project(tmp_path)
    for rel in ("ui", "tests"):
        folder = tmp_path / rel
        folder.mkdir()
        (folder / "package.json").write_text('{"scripts":{"build":"bun run bundle"}}')
        (folder / "bun.lock").write_text("{}")
    events = []

    def asset(_sb, rel):
        assert _sb is sb and rel == "ui"
        dest = tmp_path / rel / "dist"
        dest.mkdir()
        events.append("assets")
        return dest

    monkeypatch.setattr(bun, "build_asset", asset)
    monkeypatch.setattr(go_deploy, "deps", lambda *a, **kw: "fixed-runner")

    def db(name, dep):
        assert name == "sql" and dep == ("postgres", "15-alpine")
        events.append("database")

    def start(name, image, args, **kwargs):
        assert image == "fixed-runner" and name == "application"
        assert kwargs["source"] is True and kwargs["work"] == "/source/."
        env = kwargs["env"]
        assert env["DB_HOST"] == "sql" and env["DB_DATABASE"] == "test"
        assert env["DB_PASSWORD"] == sb.secret
        assert env["TEST_HTTP_ADDR"] == "0.0.0.0:8877"
        assert env["TEST_ADMIN_USERNAME"] == sb.fixture["account"]
        assert env["TEST_ADMIN_PASSWORD"] == sb.fixture["password"]
        assert "UNRELATED" not in env and "external-secret" not in str(env)
        assert args[3:] == ["./cmd", "--migrate", "--config", "", "--config", ""]
        assert "ledger" not in args[1] and "--migrate" not in args[1]
        assert 'exec /tmp/app "$1" "$2"' in args[1]
        sb.info["services"].append({"name": name})
        events.append("start")

    sb.infrastructure = db
    sb.start = start
    sb.gateway = lambda: events.append("gateway")
    [option] = go_deploy.alternatives(sb)
    assert option["bun_assets"] == ["ui"]
    go_deploy.launch(sb, option)
    assert events == ["assets", "database", "start", "gateway"]
    assert sb.primary == ("application", 8877)
    assert sb.fixture["password"] not in str(sb.info)
    assert sb.secret not in str(sb.info)
    assert sb.project["workdirs"]["go-test"] == "."
