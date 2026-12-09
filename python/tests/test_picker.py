"""Tests for the Google Picker grant flow."""
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from picker import (
    PickerSession,
    app_id_from_client_id,
    generate_picker_page,
    start_picker_server,
)


def test_app_id_from_client_id():
    assert app_id_from_client_id("618941667456-abc.apps.googleusercontent.com") == "618941667456"
    assert app_id_from_client_id("placeholder") is None
    assert app_id_from_client_id(None) is None


def test_generate_picker_page_embeds_config_safely():
    page = generate_picker_page("tok</script>", "123", ["fileA"], None)
    assert '"appId": "123"' in page
    assert '"fileIds": ["fileA"]' in page
    assert "tok</script>" not in page


def test_picker_server_records_picked_files():
    session = PickerSession("<html>picker</html>")
    server = start_picker_server(session)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/") as resp:
            assert resp.read() == b"<html>picker</html>"
        body = json.dumps([{"id": "fileA", "name": "Doc"}]).encode()
        req = urllib.request.Request(base + "/picked", data=body, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req).close()
        assert session.done.wait(2)
        assert session.picked == [{"id": "fileA", "name": "Doc"}]
    finally:
        server.shutdown()


def test_generate_picker_page_embeds_query():
    page = generate_picker_page("tok", "123", [], None, "Notes by Gemini")
    assert '"query": "Notes by Gemini"' in page
    assert "view.setQuery(CONFIG.query)" in page
