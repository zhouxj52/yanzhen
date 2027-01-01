"""Native reachability baseline for the bundled disposable application only."""
from fastapi.testclient import TestClient
from sample.app import app

client = TestClient(app, headers={"X-Verify-Sandbox": "a"*32})


def test_note_api_is_reachable():
    assert client.get("/app/persistence_bug/api/note").status_code == 200


def test_note_page_is_reachable():
    assert client.get("/app/healthy/").status_code == 200
