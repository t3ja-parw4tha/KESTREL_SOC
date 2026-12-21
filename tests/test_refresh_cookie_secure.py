"""Refresh cookies stay Secure in production and on HTTPS."""

from starlette.requests import Request

from app.config import get_settings
from app.security.auth import refresh_cookie_secure


def _request(scheme: str) -> Request:
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": scheme,
            "path": "/api/v1/auth/login",
            "raw_path": b"/api/v1/auth/login",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 123),
            "server": ("test", 80 if scheme == "http" else 443),
        }
    )


def test_refresh_cookie_secure_for_production_flag(monkeypatch):
    monkeypatch.setenv("PRODUCTION", "1")
    monkeypatch.setenv("ENVIRONMENT", "development")
    get_settings.cache_clear()
    try:
        assert refresh_cookie_secure(_request("http")) is True
    finally:
        get_settings.cache_clear()


def test_refresh_cookie_secure_for_env_production(monkeypatch):
    monkeypatch.delenv("PRODUCTION", raising=False)
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    get_settings.cache_clear()
    try:
        assert refresh_cookie_secure(_request("http")) is True
    finally:
        get_settings.cache_clear()


def test_refresh_cookie_secure_on_https(monkeypatch):
    monkeypatch.delenv("PRODUCTION", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "development")
    get_settings.cache_clear()
    try:
        assert refresh_cookie_secure(_request("https")) is True
    finally:
        get_settings.cache_clear()


def test_refresh_cookie_allows_local_http(monkeypatch):
    monkeypatch.delenv("PRODUCTION", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("DEBUG", "false")
    get_settings.cache_clear()
    try:
        assert refresh_cookie_secure(_request("http")) is False
    finally:
        get_settings.cache_clear()
