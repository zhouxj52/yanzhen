"""Fixture-only PostgreSQL extension checks. Never start a database here."""

from types import SimpleNamespace

import pytest

from yanzhen.acceptanything import extensions as ext


def workflow(tmp_path, body, name="examples.yml"):
    target = tmp_path / ".github" / "workflows" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "jobs:\n  unit:\n    services:\n      pg_data:\n        image: postgres:15\n"
        "    steps:\n      - run: |\n" + "".join("          " + s + "\n" for s in body)
    )
    return target


def test_ci_only_static_extensions(tmp_path):
    workflow(
        tmp_path,
        [
            "# psql db -c 'CREATE EXTENSION unaccent;'",
            "psql -U runner -d db -c 'CREATE EXTENSION IF NOT EXISTS citext;'",
            """psql db -c 'CREATE EXTENSION "uuid-ossp";'""",
            "psql db -c 'create extension citext'",
            "pytest -q",
        ],
    )
    assert ext.detect_extensions(tmp_path) == ("citext", "uuid-ossp")
    workflow(tmp_path, ["psql db -c 'CREATE EXTENSION unaccent'"], "other.yml")
    with pytest.raises(ValueError):
        ext.detect_extensions(tmp_path)


@pytest.mark.parametrize(
    "body",
    [
        ["psql db -c 'CREATE EXTENSION custom'"],
        ["psql db -c 'CREATE EXTENSION citext; SELECT 1;'"],
        [
            "psql db -c 'CREATE EXTENSION unaccent'",
            "psql db2 -c 'CREATE EXTENSION citext'",
        ],
        ["psql db -c 'CREATE EXTENSION citext' && other"],
        ["psql db -c 'CREATE EXTENSION $NAME'"],
    ],
)
def test_no_external_or_ambiguous_sql(tmp_path, body):
    workflow(tmp_path, body)
    with pytest.raises(ValueError):
        ext.detect_extensions(tmp_path)


def test_fixed_queries_and_attested_readback(monkeypatch):
    queries = []

    def fake(*args, **kwargs):
        assert args[:3] == ("exec", "f" * 64, "sh")
        assert kwargs["capture"] is True and "-X" in args[4]
        queries.append(args[-1])
        return SimpleNamespace(
            returncode=0,
            stdout=b"pg_trgm\ncitext\n" if args[-1].startswith("SELECT") else b"",
        )

    monkeypatch.setattr(ext, "docker", fake)
    record = ext.ensure_extensions("f" * 64, ("pg_trgm", "citext"))
    assert record == {
        "version": 1,
        "requested": ["citext", "pg_trgm"],
        "observed": ["citext", "pg_trgm"],
        "probe": "pg_extension",
    }
    assert len(queries) == 3 and queries[0] == 'CREATE EXTENSION IF NOT EXISTS "citext"'
    with pytest.raises(ValueError, match="未完整读回"):
        ext.ensure_extensions("f" * 64, ("pg_trgm",))
    size = len(queries)
    for ident, bundle in [
        ("bad", ("citext",)),
        ("f" * 64, ("custom",)),
        ("f" * 64, ("citext", "citext")),
    ]:
        with pytest.raises(ValueError):
            ext.ensure_extensions(ident, bundle)
    assert len(queries) == size
