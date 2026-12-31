"""Unit tests for token server request handling (base URL from request)."""


from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace
from typing import cast

from main import _request_base_url


def _make_handler(headers: dict, port: int = 8080) -> BaseHTTPRequestHandler:
    """Minimal stand-in for a request handler: .headers.get() and .port."""
    stub = SimpleNamespace(port=port, headers=SimpleNamespace(get=lambda k, d=None: headers.get(k, d)))
    return cast(BaseHTTPRequestHandler, stub)


def test_request_base_url_uses_host() -> None:
    """Base URL uses Host header when no proxy headers."""
    handler = _make_handler({"Host": "myserver.example.com:8080"}, port=8080)
    assert _request_base_url(handler, 8080) == "http://myserver.example.com:8080"


def test_request_base_url_uses_x_forwarded() -> None:
    """Base URL uses X-Forwarded-Proto and X-Forwarded-Host when behind proxy."""
    handler = _make_handler(
        {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "token.example.com"},
        port=8080,
    )
    assert _request_base_url(handler, 8080) == "https://token.example.com"


def test_request_base_url_fallback_localhost() -> None:
    """Base URL falls back to localhost:port when no Host."""
    handler = _make_handler({}, port=3000)
    assert _request_base_url(handler, 3000) == "http://localhost:3000"


def test_request_base_url_first_value_only() -> None:
    """First value is used when header has multiple (e.g. multiple proxies)."""
    handler = _make_handler(
        {"X-Forwarded-Proto": "https, http", "X-Forwarded-Host": "token.example.com, internal"},
        port=8080,
    )
    assert _request_base_url(handler, 8080) == "https://token.example.com"


# --- OAuth callback allowlist -------------------------------------------------

from main import _callback_allowed, _valid_session_id  # noqa: E402


def test_callback_absent_is_allowed(monkeypatch) -> None:
    """No callback = CLI success page, not an exfiltration target."""
    monkeypatch.delenv("OAUTH_CALLBACK_ALLOWLIST", raising=False)
    assert _callback_allowed(None) is True
    assert _callback_allowed("") is True


def test_callback_loopback_is_allowed(monkeypatch) -> None:
    """The CLI/MCP listener on loopback may receive the token."""
    monkeypatch.delenv("OAUTH_CALLBACK_ALLOWLIST", raising=False)
    assert _callback_allowed("http://127.0.0.1:8765/oauth2callback") is True
    assert _callback_allowed("http://localhost:3000/cb") is True
    assert _callback_allowed("http://[::1]:8765/cb") is True


def test_callback_external_is_refused_by_default(monkeypatch) -> None:
    """An attacker-supplied callback URL is refused unless explicitly allowlisted."""
    monkeypatch.delenv("OAUTH_CALLBACK_ALLOWLIST", raising=False)
    assert _callback_allowed("https://attacker.example/steal") is False
    assert _callback_allowed("https://evil.example@127.0.0.1/steal") is False
    assert _callback_allowed("javascript:alert(1)") is False
    assert _callback_allowed("https://mcp.example.com/cb") is False


def test_callback_allowlist_env_matches_origin(monkeypatch) -> None:
    """An allowlisted origin (scheme + host + port) is accepted; lookalikes are not."""
    monkeypatch.setenv("OAUTH_CALLBACK_ALLOWLIST", "https://mcp.example.com, https://other.example:8443/")
    assert _callback_allowed("https://mcp.example.com/oauth2callback") is True
    assert _callback_allowed("https://other.example:8443/cb") is True
    assert _callback_allowed("https://mcp.example.com.evil.example/cb") is False
    assert _callback_allowed("http://mcp.example.com/cb") is False


def test_valid_session_id_rejects_garbage() -> None:
    """A malformed session id is replaced; a well-formed one is kept."""
    assert _valid_session_id("abc123_-.") == "abc123_-."
    assert _valid_session_id("bad state?&x=1") != "bad state?&x=1"
    assert len(_valid_session_id(None)) == 32
    assert len(_valid_session_id("")) == 32
    assert len(_valid_session_id("a" * 200)) == 32
