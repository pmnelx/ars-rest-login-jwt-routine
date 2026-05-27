#!/usr/bin/env python3
"""Keep a fresh BMC ITSM (Remedy/Helix) JWT on disk.

Logs in to the AR System REST API, writes the JWT to a file, then loops on a
fixed interval: each tick it reads the stored token, decodes its `exp` claim,
and re-logs in whenever the remaining lifetime falls below a threshold.
"""

import base64
import json
import logging
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("jwt-routine")

SCRIPT_DIR = Path(__file__).resolve().parent


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name, default)
    return value.strip() if isinstance(value, str) else value


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    try:
        return int(raw) if raw else default
    except ValueError:
        log.warning("Invalid integer for %s=%r, using %d", name, raw, default)
        return default


BASE_URL = (_env("BMC_BASE_URL") or "").rstrip("/")
USERNAME = _env("BMC_USERNAME")
PASSWORD = _env("BMC_PASSWORD")
AUTH_STRING = _env("BMC_AUTH_STRING") or ""

_token_path = Path(_env("TOKEN_FILE") or "token.jwt")
TOKEN_FILE = _token_path if _token_path.is_absolute() else SCRIPT_DIR / _token_path

_counter_path = Path(_env("COUNTER_FILE") or "token_count.log")
COUNTER_FILE = _counter_path if _counter_path.is_absolute() else SCRIPT_DIR / _counter_path

REFRESH_THRESHOLD = _env_int("REFRESH_THRESHOLD_MINUTES", 15) * 60
CHECK_INTERVAL = _env_int("CHECK_INTERVAL_MINUTES", 5) * 60
VERIFY_SSL = (_env("VERIFY_SSL") or "true").lower() not in ("false", "0", "no")


def login() -> str:
    """Authenticate against the JWT login endpoint and return the raw token.

    BMC's `/api/jwt/login` returns the token as a plain-text response body.
    """
    url = f"{BASE_URL}/api/jwt/login"
    data = {"username": USERNAME, "password": PASSWORD}
    if AUTH_STRING:
        data["authString"] = AUTH_STRING

    log.info("Requesting new token from %s", url)
    resp = requests.post(
        url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        verify=VERIFY_SSL,
        timeout=30,
    )
    resp.raise_for_status()

    token = resp.text.strip()
    if not token:
        raise RuntimeError("Login succeeded but the response contained no token")
    return token


def decode_exp(token: str) -> datetime | None:
    """Return the JWT `exp` as an aware UTC datetime, or None if it can't be read.

    BMC JWTs always carry an `exp` claim, so None here means the token is
    malformed and should be treated as expired.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        # JWT uses base64url without padding; pad to a multiple of 4.
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (ValueError, json.JSONDecodeError):
        return None

    exp = payload.get("exp")
    if exp is None:
        return None
    return datetime.fromtimestamp(int(exp), tz=timezone.utc)


def store_token(token: str) -> None:
    """Write the token to disk with owner-only permissions."""
    TOKEN_FILE.write_text(token)
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass  # e.g. on filesystems that don't support chmod (some Windows mounts)
    log.info("Token written to %s", TOKEN_FILE)


def read_token() -> str | None:
    if not TOKEN_FILE.exists():
        return None
    token = TOKEN_FILE.read_text().strip()
    return token or None


def _last_count() -> int:
    """Return the highest count recorded in the counter file, or 0 if none."""
    if not COUNTER_FILE.exists():
        return 0
    last = 0
    for line in COUNTER_FILE.read_text().splitlines():
        head = line.split(maxsplit=1)[0] if line.strip() else ""
        if head.isdigit():
            last = int(head)
    return last


def record_issuance(token: str) -> int:
    """Append a 'count  timestamp  expiry' line to the counter file.

    Returns the new running count. The count persists across restarts by
    continuing from the highest value already in the file.
    """
    count = _last_count() + 1
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    expiry = decode_exp(token)
    exp_str = expiry.strftime("%Y-%m-%dT%H:%M:%SZ") if expiry else "unknown"
    with COUNTER_FILE.open("a") as fh:
        fh.write(f"{count}\t{now}\texpires {exp_str}\n")
    log.info("Issued token #%d at %s (expires %s)", count, now, exp_str)
    return count


def issue_token() -> None:
    """Log in for a fresh token, store it, and record the issuance."""
    token = login()
    store_token(token)
    record_issuance(token)


def seconds_until_expiry(token: str) -> float:
    """Seconds remaining before the token expires.

    A token that can't be decoded is treated as already expired (returns 0) so
    the caller refreshes it.
    """
    expiry = decode_exp(token)
    if expiry is None:
        log.warning("Stored token has no readable `exp` claim; treating as expired.")
        return 0.0
    return (expiry - datetime.now(timezone.utc)).total_seconds()


def ensure_fresh_token() -> None:
    """Refresh the stored token if it's missing or close to expiring."""
    token = read_token()

    if token is None:
        log.info("No token on disk yet.")
        issue_token()
        return

    remaining = seconds_until_expiry(token)
    mins = remaining / 60
    if remaining < REFRESH_THRESHOLD:
        log.info("Token expires in %.1f min (< %d min threshold). Refreshing.",
                 mins, REFRESH_THRESHOLD // 60)
        issue_token()
    else:
        log.info("Token healthy: %.1f min remaining. No refresh needed.", mins)


def validate_config() -> None:
    missing = [n for n, v in
               (("BMC_BASE_URL", BASE_URL), ("BMC_USERNAME", USERNAME),
                ("BMC_PASSWORD", PASSWORD)) if not v]
    if missing:
        log.error("Missing required config: %s. Copy .env.example to .env and fill it in.",
                  ", ".join(missing))
        sys.exit(1)


_running = True


def _stop(signum, _frame):
    global _running
    log.info("Received signal %s, shutting down.", signum)
    _running = False


def main() -> None:
    validate_config()
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    log.info("Starting JWT routine: check every %d min, refresh under %d min.",
             CHECK_INTERVAL // 60, REFRESH_THRESHOLD // 60)

    while _running:
        try:
            ensure_fresh_token()
        except requests.RequestException as exc:
            log.error("HTTP error during token refresh: %s", exc)
        except Exception as exc:  # keep the loop alive on unexpected errors
            log.exception("Unexpected error: %s", exc)

        # Sleep in short slices so signals are handled promptly.
        slept = 0
        while _running and slept < CHECK_INTERVAL:
            time.sleep(min(1, CHECK_INTERVAL - slept))
            slept += 1

    log.info("Stopped.")


if __name__ == "__main__":
    main()
