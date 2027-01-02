"""Public, explicitly re-exported names are navigation hints, never oracles."""

import pytest
from yanzhen.acceptanything import harness_journeys as journeys
from yanzhen.acceptanything.harness_signatures import lookup

IMPORT = "from products.legacy import Basket"
HINT = IMPORT + " → from products import Basket"


def source(root, filename, body):
    path = root / filename
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(body)


def lookup_hint(root, code=IMPORT):
    return lookup(root, code, ["products", "elsewhere"], exported_alternatives=True)


def setup(root, reexport):
    source(root, "products/__init__.py", reexport)
    source(
        root,
        "products/cart.py",
        "class Basket:\n    def put(self, n=13345): raise RuntimeError()",
    )


@pytest.mark.parametrize("prefix", ["", "src"])
@pytest.mark.parametrize(
    "reexport",
    ["from .cart import Basket", "from products.cart import Basket as Basket"],
)
def test_missing_module_is_only_a_planning_hint(tmp_path, prefix, reexport):
    setup(tmp_path / prefix, reexport)
    assert lookup_hint(tmp_path, IMPORT + " as B") == [HINT]
    assert not lookup(tmp_path, IMPORT, ["products"])
    assert not lookup_hint(tmp_path, IMPORT.replace("legacy", "cart"))
    page = dict(
        topic="products",
        focus="",
        usage=[IMPORT],
        alternative_imports=[HINT],
        sources=[{"quote": "The order lists the added items."}],
    )
    data = journeys.payload(page, {"focus": "test"})
    assert data["import_hints"] == [HINT]
    assert data["usage"] == [IMPORT]
    assert data["sources"] == {"1": "The order lists the added items."}
    assert "13345" not in str(data)


@pytest.mark.parametrize(
    "reexport",
    [
        "from .cart import *",
        "from .other import Basket",
        "from . import Basket",
        "from .cart import Basket\nfrom .cart import Basket",
        "from .cart import Basket\nfrom .other import *",
        "from .cart import Basket\nBasket = None",
        "from .cart import Basket\nclass Basket: pass",
        "from other import Basket",
        "from elsewhere import Basket",
        "from .cart import Something as Basket",
        "from .legacy import Basket",
        "from ..cart import Basket",
        "from ._cart import Basket",
        "if False:\n    from .cart import Basket",
    ],
)
def test_reject_ambiguous_hidden_or_unrelated_targets(tmp_path, reexport):
    setup(tmp_path, reexport)
    source(tmp_path, "elsewhere/__init__.py", "class Basket: pass")
    source(tmp_path, "products/_cart.py", "class Basket: pass")
    assert not lookup_hint(tmp_path)


def test_reexports_may_not_follow_an_indirect_external_module(tmp_path):
    setup(tmp_path, "from .compat import Basket")
    source(tmp_path, "products/compat.py", "from elsewhere import Basket")
    source(tmp_path, "elsewhere/__init__.py", "class Basket: pass")
    assert not lookup_hint(tmp_path)


def test_no_invented_aliases_or_replacement_of_existing_module(tmp_path):
    setup(tmp_path, "from .cart import Basket")
    assert not lookup_hint(tmp_path, "import products.legacy as old\nold.Basket()")
    assert not lookup_hint(tmp_path, "from .legacy import Basket")
    assert not lookup_hint(tmp_path, "from products._legacy import Basket")
    source(tmp_path, "products/legacy.py", "class Other: pass")
    assert not lookup_hint(tmp_path)
