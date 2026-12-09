"""Unit tests for the Slides helpers: outline, slide lookup and request parsing."""

import pytest

from main import _parse_slide_requests, _resolve_slide, _slides_outline

PRESENTATION = {
    "title": "QBR",
    "revisionId": "rev1",
    "slides": [
        {"objectId": "p", "pageElements": [
            {"objectId": "t1", "shape": {"text": {"textElements": [
                {"paragraphMarker": {}}, {"textRun": {"content": "Hello\n"}}]}}},
            {"objectId": "img", "image": {}},
        ]},
        {"objectId": "s2", "pageElements": [{"objectId": "tbl", "table": {}}]},
    ],
}


def test_outline_lists_slides_and_text() -> None:
    """Each slide gets a header; only elements with text (or tables) are listed."""
    assert _slides_outline(PRESENTATION) == [
        "QBR  revision rev1",
        "--- slide 1 (p)",
        "  [t1] 'Hello'",
        "--- slide 2 (s2)",
        "  [tbl] '[table]'",
    ]


def test_resolve_slide_by_number_or_id() -> None:
    """A 1-based number or an object id both resolve; anything else is an error."""
    assert _resolve_slide(PRESENTATION, "2") == "s2"
    assert _resolve_slide(PRESENTATION, "p") == "p"
    with pytest.raises(ValueError):
        _resolve_slide(PRESENTATION, "3")


def test_parse_requests_accepts_list_or_body() -> None:
    """Both a bare list and a {"requests": [...]} body are accepted; other shapes are refused."""
    req = [{"deleteObject": {"objectId": "x"}}]
    assert _parse_slide_requests('[{"deleteObject": {"objectId": "x"}}]') == req
    assert _parse_slide_requests('{"requests": [{"deleteObject": {"objectId": "x"}}]}') == req
    with pytest.raises(ValueError):
        _parse_slide_requests('{"deleteObject": {}}')
