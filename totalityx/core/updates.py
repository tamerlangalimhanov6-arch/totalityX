"""Check GitHub Releases for a newer totalityX version (standard library only).

The check runs only when the user presses the button in Settings: nothing is requested at
startup, nothing is downloaded or installed automatically, and only the public GitHub API
is contacted.  Network/API failures are returned as a user-facing Russian message.
"""
from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.request

from .. import __version__
from .logger import get_logger

log = get_logger("updates")

GITHUB_REPO = "tamerlangalimhanov6-arch/totalityX"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
REQUEST_TIMEOUT = 8.0
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_NOTES_LEN = 1500

_VERSION_RE = re.compile(r"^\s*[vV]?(\d+(?:\.\d+)*)(?:[-+][0-9A-Za-z.\-+]*)?\s*$")


def parse_version(value) -> tuple[int, ...] | None:
    """Parse ``v0.2.1`` / ``0.2.1`` / ``v0.2.0-beta.1`` into a tuple of ints, or None."""
    if not isinstance(value, str):
        return None
    match = _VERSION_RE.match(value)
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return None


def compare_versions(left, right) -> int:
    """Compare two version strings numerically: -1, 0 or 1 (invalid versions sort as 0)."""
    a = parse_version(left) or (0,)
    b = parse_version(right) or (0,)
    length = max(len(a), len(b))
    a = a + (0,) * (length - len(a))
    b = b + (0,) * (length - len(b))
    return (a > b) - (a < b)


def is_newer(latest, current) -> bool:
    """True when ``latest`` is a valid version strictly newer than ``current``."""
    if parse_version(latest) is None or parse_version(current) is None:
        return False
    return compare_versions(latest, current) > 0


def _version_text(parsed: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in parsed)


def _safe_release_url(value) -> str:
    """Only GitHub links from the API response are allowed; fall back to the releases page."""
    if isinstance(value, str) and value.startswith("https://github.com/"):
        return value
    return RELEASES_PAGE_URL


def _http_error_message(exc: urllib.error.HTTPError) -> str:
    code = getattr(exc, "code", 0)
    if code == 404:
        return "релизы не найдены на GitHub."
    if code in (403, 429):
        headers = getattr(exc, "headers", None)
        remaining = headers.get("X-RateLimit-Remaining") if headers is not None else None
        if code == 429 or remaining == "0":
            return "превышен лимит запросов к GitHub API, попробуйте позже."
        return "GitHub отклонил запрос (доступ ограничен)."
    if code >= 500:
        return f"сервер GitHub временно недоступен (код {code})."
    return f"GitHub вернул ошибку {code}."


def _error_result(current: str, message: str) -> dict:
    log.warning("Update check failed: %s", message)
    return {
        "status": "error",
        "current": current,
        "latest": "",
        "tag": "",
        "url": RELEASES_PAGE_URL,
        "name": "",
        "notes": "",
        "error": message,
    }


def check_for_update(current: str | None = None, opener=None, timeout: float = REQUEST_TIMEOUT) -> dict:
    """Ask GitHub for the latest release and compare it with the running version.

    Returns a dict with ``status`` equal to ``"update"``, ``"current"`` or ``"error"``.
    ``opener`` (default :func:`urllib.request.urlopen`) is injectable for tests.
    """
    current = current or __version__
    parsed_current = parse_version(current)
    if parsed_current is None:
        return _error_result(current, "не удалось определить установленную версию.")
    open_url = opener or urllib.request.urlopen
    request = urllib.request.Request(
        LATEST_RELEASE_API,
        headers={
            "User-Agent": f"totalityX/{current}",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with open_url(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        return _error_result(current, _http_error_message(exc))
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return _error_result(current, "превышено время ожидания ответа GitHub.")
        return _error_result(current, f"нет подключения к GitHub ({reason or 'сеть недоступна'}).")
    except (TimeoutError, socket.timeout):
        return _error_result(current, "превышено время ожидания ответа GitHub.")
    except Exception as exc:  # noqa: BLE001 - a failed check must never crash the UI
        return _error_result(current, f"ошибка запроса ({exc.__class__.__name__}).")

    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return _error_result(current, "GitHub вернул некорректный ответ (не JSON).")
    if not isinstance(data, dict):
        return _error_result(current, "GitHub вернул неожиданный формат ответа.")

    tag = data.get("tag_name")
    parsed_latest = parse_version(tag)
    if parsed_latest is None:
        return _error_result(current, "GitHub вернул релиз с некорректной версией.")
    if data.get("draft") or data.get("prerelease"):
        # /releases/latest never returns drafts/prereleases, but guard against API changes.
        return _error_result(current, "последний релиз на GitHub пока не опубликован.")

    latest = _version_text(parsed_latest)
    status = "update" if is_newer(latest, current) else "current"
    name = data.get("name")
    notes = data.get("body")
    result = {
        "status": status,
        "current": current,
        "latest": latest,
        "tag": tag if isinstance(tag, str) else f"v{latest}",
        "url": _safe_release_url(data.get("html_url")),
        "name": name if isinstance(name, str) else "",
        "notes": notes[:MAX_NOTES_LEN] if isinstance(notes, str) else "",
        "error": "",
    }
    log.info("Update check: current=%s latest=%s status=%s", current, latest, status)
    return result
