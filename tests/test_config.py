"""Unit tests for config.py (uses isolated environment and mock secrets only)."""

import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

import config


def test_streamlit_config_is_valid_toml_file() -> None:
    config_path = Path(".streamlit/config.toml")
    assert config_path.is_file()
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert data["theme"]["base"] == "dark"
    assert data["theme"]["primaryColor"] == "#00f5d4"


def test_get_nvd_headers_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(config, "NVD_API_KEY", "")
    monkeypatch.setattr(config, "_INITIAL_NVD_API_KEY", "")
    monkeypatch.setattr(config, "_read_streamlit_secret", lambda _: "")

    headers = config.get_nvd_headers()
    assert headers == {"User-Agent": config.DEFAULT_USER_AGENT}
    assert "apiKey" not in headers


def test_get_nvd_headers_reads_dynamic_env_and_strips_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config, "NVD_API_KEY", "")
    monkeypatch.setattr(config, "_INITIAL_NVD_API_KEY", "")
    monkeypatch.setenv("NVD_API_KEY", "  test-nvd-key-123  ")

    headers = config.get_nvd_headers()
    assert headers["apiKey"] == "test-nvd-key-123"


def test_get_nvd_headers_ignores_blank_whitespace_env_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config, "NVD_API_KEY", "")
    monkeypatch.setattr(config, "_INITIAL_NVD_API_KEY", "")
    monkeypatch.setenv("NVD_API_KEY", "   ")

    headers = config.get_nvd_headers()
    assert "apiKey" not in headers


def test_get_nvd_headers_supports_module_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(config, "_INITIAL_NVD_API_KEY", "")
    monkeypatch.setattr(config, "NVD_API_KEY", "override-key")

    headers = config.get_nvd_headers()
    assert headers["apiKey"] == "override-key"


def test_get_nvd_api_key_falls_back_to_streamlit_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(config, "NVD_API_KEY", "")
    monkeypatch.setattr(config, "_INITIAL_NVD_API_KEY", "")

    fake_st = SimpleNamespace(secrets={"NVD_API_KEY": "  secret-key-456  "})
    monkeypatch.setitem(config.sys.modules, "streamlit", fake_st)

    assert config.get_nvd_api_key() == "secret-key-456"
    assert config.get_nvd_headers()["apiKey"] == "secret-key-456"


def test_read_streamlit_secret_handles_missing_secrets_gracefully(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailingSecrets:
        def get(self, _key: str, _default: str = "") -> str:
            raise FileNotFoundError("no secrets.toml")

    monkeypatch.setitem(config.sys.modules, "streamlit", SimpleNamespace(secrets=FailingSecrets()))
    assert config._read_streamlit_secret("NVD_API_KEY") == ""
