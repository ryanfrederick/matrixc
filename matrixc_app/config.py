"""Configuration, credentials and on-disk locations."""

import json
import os
import ssl
from pathlib import Path

APP = "matrixc"


def _xdg(var: str, default: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / default) / APP


CONFIG_DIR = _xdg("XDG_CONFIG_HOME", ".config")
DATA_DIR = _xdg("XDG_DATA_HOME", ".local/share")
STATE_DIR = _xdg("XDG_STATE_HOME", ".local/state")

CONFIG_FILE = CONFIG_DIR / "config.json"
CREDENTIALS_FILE = CONFIG_DIR / "credentials.json"
STORE_DIR = DATA_DIR / "store"          # encryption keys (Olm/Megolm sessions)
LOG_FILE = STATE_DIR / "matrixc.log"

DEFAULTS = {
    # e.g. "https://matrix.example.com" or "https://matrix.example.com:8448"
    "homeserver": "",
    # TLS: verify certificates (true), or false to skip verification entirely.
    "ssl_verify": True,
    # Path to a CA / self-signed certificate (PEM) to trust, e.g. matrix.crt.
    "ca_file": None,
    # Where received attachments are saved before you choose keep / delete.
    "download_dir": str(Path.home() / "Downloads" / "matrixc"),
    # Messages fetched per room at startup and per history page.
    "timeline_limit": 40,
    # Encrypt to devices you have not manually verified (like most clients).
    # Set false to refuse sending until every device is trusted or blacklisted.
    "send_to_unverified": True,
    # Terminal bell on mentions and direct messages.
    "bell": True,
    # Show join/leave/name-change events in the timeline.
    "show_membership_events": True,
    # Let others see when you are typing.
    "send_typing": True,
    # Send read receipts when you view a room.
    "send_read_receipts": True,
    # 24-hour clock in the timeline.
    "clock_24h": True,
}


def ensure_dirs() -> None:
    for d in (CONFIG_DIR, DATA_DIR, STORE_DIR, STATE_DIR):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)


def _write_private(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE) as f:
            cfg.update(json.load(f))
    return cfg


def save_config(cfg: dict) -> None:
    _write_private(CONFIG_FILE, cfg)


def load_credentials() -> dict | None:
    if not CREDENTIALS_FILE.exists():
        return None
    with open(CREDENTIALS_FILE) as f:
        creds = json.load(f)
    if all(creds.get(k) for k in ("homeserver", "user_id", "device_id", "access_token")):
        return creds
    return None


def save_credentials(creds: dict) -> None:
    _write_private(CREDENTIALS_FILE, creds)


def delete_credentials() -> None:
    try:
        CREDENTIALS_FILE.unlink()
    except FileNotFoundError:
        pass


def ssl_setting(cfg: dict):
    """Return what nio's AsyncClient expects for its ``ssl`` argument."""
    if not cfg.get("ssl_verify", True):
        return False
    ca = cfg.get("ca_file")
    if ca:
        ctx = ssl.create_default_context(cafile=os.path.expanduser(ca))
        # Self-signed certificates often only carry the name in the CN field.
        ctx.hostname_checks_common_name = True
        return ctx
    return None  # system default verification
