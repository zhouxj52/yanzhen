import os

import pytest

from yanzhen.acceptanything.harness_signatures import lookup


def _write(path, code):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code)


def test_reads_names_only_and_never_loads_code(tmp_path):
    _write(
        tmp_path / "src/ledger/__init__.py", "from .public import Internal as Store\n"
    )
    _write(
        tmp_path / "src/ledger/public.py",
        """
raise AssertionError("no importing")
class Internal:
    def __init__(self, k: 'not-to-read', /, kind=unguarded(), *, level=9001): ...
    def _private(self): ...
    @staticmethod
    def check(val, *args, default="answer", **kwargs): ...
    @classmethod
    def create(cls, data): ...
    @property
    def amount(self): ...
    @amount.setter
    def amount(self, value): ...
    async def get(self, key): return "secret-value"
    async def events(self): yield 311
    async def close(self):
        def inner():
            yield 311
""",
    )
    assert lookup(
        tmp_path, "from ledger import Store as S\ns=S(1)\ns.get(1)", ["ledger"]
    ) == [
        "from ledger import Store",
        "Store(k, /, kind=..., *, level=...)",
        "Store.check(val, *args, default=..., **kwargs)",
        "Store.create(data)",
        "Store.amount",
        "await Store.get(key)",
        "async for … in Store.events()",
        "await Store.close()",
    ]


def test_qualified_and_aliased_imports_stubs_and_explicit_reexports(tmp_path):
    _write(tmp_path / "pkg/io.pyi", "async def read(name, *, limit: int=9): ...")
    _write(tmp_path / "pkg/io.py", "def read(actual): raise ValueError")
    for code in [
        "import pkg.io\npkg.io.read(8)",
        "from pkg import io\nio.read(8)",
        "import pkg.io as stream\nstream.read(9)",
    ]:
        assert lookup(tmp_path, code, ["pkg"]) == [
            "from pkg.io import read",
            "await read(name, *, limit=...)",
        ]
    assert not lookup(tmp_path, "from pkg.io import read", ["other"])


def test_bad_source_and_cycle_do_not_block_valid_imports(tmp_path):
    _write(
        tmp_path / "pkg/__init__.py",
        "from .api import bad\nfrom external import skip\nfrom ..escaped import mistaken",
    )
    _write(tmp_path / "pkg/api.py", "from . import bad")
    _write(tmp_path / "pkg/invalid.py", "def !")
    _write(tmp_path / "pkg/tools.py", "def usable(value): return 'irrelevant'")
    _write(tmp_path / "external.py", "def skip(leak): ...")
    rows = lookup(
        tmp_path,
        "from pkg import bad,skip,mistaken\nfrom pkg.invalid import missing\nfrom pkg.tools import usable",
        ["pkg"],
    )
    assert rows == ["from pkg.tools import usable", "usable(value)"]
    assert not lookup(tmp_path, "not valid !", ["pkg"])


@pytest.mark.parametrize("component", ["module", "folder", "src"])
def test_never_follows_symlink(tmp_path, component):
    root = tmp_path / "repo"
    root.mkdir()
    external = tmp_path / "outside"
    _write(external / "pkg/io.py", "def read(leak): ...")
    if component == "module":
        (root / "pkg").mkdir()
        (root / "pkg/io.py").symlink_to(external / "pkg/io.py")
    elif component == "folder":
        (root / "pkg").symlink_to(external / "pkg", target_is_directory=True)
    else:
        (root / "src").symlink_to(external, target_is_directory=True)
    assert not lookup(root, "from pkg.io import read", ["pkg"])


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX file type")
def test_nonregular_module_never_blocks(tmp_path):
    os.mkfifo(tmp_path / "demo.py")
    assert not lookup(tmp_path, "from demo import run", ["demo"])
