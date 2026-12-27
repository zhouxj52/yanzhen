"""Optional sample startup needs proof of the actual service, data and reachable new page."""

import asyncio
from copy import deepcopy
import runpy
from types import SimpleNamespace

import pytest
from yanzhen.acceptanything import django_samples as ds

REVIEW = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")
CMD = "create_demo_record"
FILE = "src/shop/management/commands/" + CMD + ".py"
BASE = """from django.core.management.base import BaseCommand
class Command(BaseCommand):
    def add_arguments(self,parser):
        parser.add_argument("--seed",type=int)
    def handle(self,*args,**options):
        pass
"""


def write(root, name, data):
    p = root / name
    p.parent.mkdir(exist_ok=True, parents=True)
    p.write_text(data)
    return p


def layout(root, wrapped):
    write(
        root,
        "src/manage.py",
        "from django.core.management import execute_from_command_line\nos.environ.setdefault('DJANGO_SETTINGS_MODULE','app.settings')\n",
    )
    write(root, FILE, BASE)
    run = "python src/manage.py "
    if wrapped:
        write(
            root,
            "justfile",
            """runner := "uv run python"
[positional-arguments]
[working-directory("src")]
cli *args:
    {{ runner }} manage.py "$@"
""",
        )
        run = "just cli "
    write(root, "docs/install.rst", "    $ " + run + CMD + "\n")
    return root / "src"


@pytest.mark.parametrize("wrapped", [True, False])
def test_only_declared_sample_and_verified_source(tmp_path, wrapped):
    app = layout(tmp_path, wrapped)
    sb = SimpleNamespace(root=tmp_path)
    (choice,) = ds.options(sb)
    assert choice["entity"] == "record" and choice["arguments"] == ["--seed", "1"]
    REVIEW["sample_source"](tmp_path, choice)
    replacement = "just cli " + CMD if wrapped else "python src/manage.py " + CMD
    write(tmp_path, "docs/install.rst", replacement + " && echo changed\n")
    assert not ds.discover(tmp_path, app)
    with pytest.raises(ValueError):
        REVIEW["sample_source"](tmp_path, choice)


@pytest.mark.parametrize(
    "invalid",
    [
        "required",
        "prompt",
        "positional",
        "subprocess",
        "duplicate",
        "symlink",
        "wrapper",
        "directory",
        "ambiguous",
        "identity",
    ],
)
def test_ambiguous_or_interactive_input_is_not_offered(tmp_path, invalid):
    app = layout(tmp_path, True)
    if invalid == "required":
        write(tmp_path, FILE, BASE.replace("type=int", "required=True"))
    if invalid == "positional":
        write(tmp_path, FILE, BASE.replace("--seed", "seed"))
    if invalid == "prompt":
        write(tmp_path, FILE, BASE.replace("pass", "input()"))
    if invalid == "subprocess":
        write(tmp_path, "justfile", 'cli *args:\n    sh ./task.sh "$@"')
    if invalid == "duplicate":
        write(tmp_path, FILE.replace("shop", "inventory"), BASE)
    if invalid == "symlink":
        (tmp_path / FILE).unlink()
        (tmp_path / FILE).symlink_to(write(tmp_path, "impl.py", BASE))
    if invalid == "wrapper":
        write(
            tmp_path,
            "justfile",
            (tmp_path / "justfile").read_text() + "    echo other\n",
        )
    if invalid == "directory":
        write(
            tmp_path,
            "justfile",
            (tmp_path / "justfile").read_text().replace('"src"', '"elsewhere"'),
        )
    if invalid == "ambiguous":
        write(tmp_path, FILE, BASE + BASE)
    if invalid == "identity":
        write(tmp_path, FILE.replace("record", "users"), BASE)
        write(tmp_path, "docs/install.rst", "python src/manage.py create_demo_users\n")
    assert ds.discover(tmp_path, app) == []


def fixture(root):
    layout(root, True)
    snapshot = "e" * 64
    environment = dict(
        environment="isolated",
        snapshot=snapshot,
        services=[dict(name="application", container="c" * 64, source_readonly=True)],
        ready={"status": 200},
        recovery=[],
        state={"account_creation": {"admin": "create_superuser"}},
    )
    return SimpleNamespace(
        root=root, info=environment, issues=[], sessions={"admin": "temporary"}
    )


def run(sb, monkeypatch, mode):
    cid = "c" * 64
    base = dict(container=cid, internal=True, network="d" * 64, exit_code=0)
    initial = dict(
        **base,
        output_sha256="a" * 64,
        model="shop.record",
        count=int(mode == "present"),
    )
    final = dict(
        **base, output_sha256="b" * 64, model="shop.record", count=1, slug="spring"
    )
    result = dict(**base, output_sha256="f" * 64)
    if mode == "nochange":
        final = initial
    if mode == "failed":
        result["exit_code"] = 1
    entries = [(True, initial), (True, initial), (False, result), (True, final)]
    before = dict(status=200, paths=[], response_sha256="2" * 64)
    after = dict(status=200, paths=["/r/spring/"], response_sha256="3" * 64)

    def invoke(sb, opt, read):
        if mode == "unavailable":
            raise ValueError("not registered")
        flag, record = entries.pop(0)
        assert flag is read
        return deepcopy(record)

    def page(sb):
        return before if len(entries) > 1 else after

    def visit(sb, b, a, f):
        assert b == before and a == after
        if mode not in ("nochange", "unconfirmed"):
            return dict(status=200, path="/r/spring/", response_sha256="4" * 64)

    monkeypatch.setattr(ds, "execute", invoke)
    monkeypatch.setattr(ds, "links", page)
    monkeypatch.setattr(ds, "visible", visit)

    class Model:
        calls = []
        max_calls = 0

        async def complete(self, task, request, model):
            assert task == "restore_environment"
            self.calls.append(task)
            return model(
                choice=0 if mode == "decline" else 1,
                purpose="使用开发文档中的示例准备数据",
            )

    asyncio.run(ds.prepare(sb, Model(), asyncio.to_thread, lambda: None))
    if mode in ("decline", "present", "unavailable"):
        assert len(entries) > 1
    return sb.info.get("recovery", [])


@pytest.mark.parametrize(
    "mode,expect",
    [
        ("nochange", "unconfirmed"),
        ("present", "present"),
        ("decline", "declined"),
        ("unconfirmed", "unconfirmed"),
        ("failed", "blocked"),
        ("normal", "seeded"),
        ("unavailable", None),
    ],
)
def test_only_count_and_landing_prove_seed(tmp_path, monkeypatch, mode, expect):
    sb = fixture(tmp_path)
    history = run(sb, monkeypatch, mode)
    if expect is None:
        assert not history and sb.info["sample_gaps"]
        return
    (row,) = history
    assert row["state"] == expect
    if mode != "decline":
        REVIEW["verify_recovery_trial"](sb.info, row, row["options"][0])
    assert sb.info["state"].get("sample_entries", []) == (
        ["/r/spring/"] if mode == "normal" else []
    )


@pytest.mark.parametrize(
    "field,key,value",
    [
        ("before_table", "count", 1),
        ("after_table", "count", 0),
        ("after_table", "model", "other.record"),
        ("after_table", "slug", "other"),
        ("after_table", "internal", False),
        ("result", "network", "6" * 64),
        ("result", "container", "1" * 64),
        ("landing", "status", 404),
        ("before_home", "paths", ["/r/spring/"]),
        ("after_home", "paths", []),
        ("after_home", "response_sha256", "2" * 64),
        ("landing", "path", "/other/"),
    ],
)
def test_source_and_effect_must_belong_to_same_receipt(
    tmp_path, monkeypatch, field, key, value
):
    sb = fixture(tmp_path)
    (row,) = run(sb, monkeypatch, "normal")
    row[field][key] = value
    with pytest.raises(ValueError):
        REVIEW["verify_recovery_trial"](sb.info, row, row["options"][0])
