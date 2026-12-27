import importlib
import os
import sys
from pathlib import Path

# Set NVD_API_KEY in your environment (.env) or .streamlit/secrets.toml
NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
_INITIAL_NVD_API_KEY = NVD_API_KEY

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

DEFAULT_USER_AGENT = "CyberRadar/2.0 (Research)"
NVD_REQUEST_TIMEOUT = 15
FEED_REQUEST_TIMEOUT = 10


def _read_streamlit_secret(key: str) -> str:
    """Safely read a secret from Streamlit without failing in CLI/headless contexts."""
    has_secrets_file = (
        Path(".streamlit/secrets.toml").is_file()
        or (Path.home() / ".streamlit" / "secrets.toml").is_file()
    )
    st_module = sys.modules.get("streamlit")
    if st_module is None and not has_secrets_file:
        return ""
    if st_module is None:
        try:
            st_module = importlib.import_module("streamlit")
        except ImportError:
            return ""
    try:
        value = st_module.secrets.get(key, "")
    except (FileNotFoundError, KeyError, AttributeError, RuntimeError, OSError, ValueError):
        return ""
    return value.strip() if isinstance(value, str) else ""


def get_nvd_api_key() -> str:
    """Return the configured NVD API key from module override, environment, or Streamlit secrets."""
    if NVD_API_KEY != _INITIAL_NVD_API_KEY:
        return NVD_API_KEY.strip()
    env_key = os.getenv("NVD_API_KEY")
    if env_key is not None:
        return env_key.strip()
    return _read_streamlit_secret("NVD_API_KEY")


def get_default_headers() -> dict[str, str]:
    """Return default HTTP headers for threat intelligence API requests."""
    return {"User-Agent": DEFAULT_USER_AGENT}


def get_nvd_headers() -> dict[str, str]:
    """Return HTTP headers for NVD API v2.0 requests, attaching apiKey when configured."""
    headers = get_default_headers()
    api_key = get_nvd_api_key()
    if api_key:
        headers["apiKey"] = api_key
    return headers
