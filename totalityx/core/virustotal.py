"""Minimal VirusTotal API v3 client (standard library only).

Workflow:
* :func:`lookup_file` — fetch an existing report by SHA-256.  Only the hash is
  sent to virustotal.com, the file itself never leaves the machine.
* :func:`upload_file` — upload a file for analysis (the caller must ask the
  user first: the file content is sent to a third-party service).
* :func:`wait_for_analysis` — poll the analysis until it completes and merge
  the result with the file report.

The API key is only ever placed in the ``x-apikey`` request header and is
never written to the application log.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

from .logger import get_logger

log = get_logger("virustotal")

API_BASE = "https://www.virustotal.com/api/v3"
GUI_FILE_URL = "https://www.virustotal.com/gui/file/{sha256}"
API_KEY_URL = "https://www.virustotal.com/gui/my-apikey"
DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024
MAX_UPLOAD_BYTES = 650 * 1024 * 1024
UPLOAD_CHUNK = 256 * 1024
POLL_INTERVAL = 15.0
MAX_POLL_WAIT = 300.0
MAX_KEY_LEN = 128
# Short per-socket timeout so cancelling/closing the window never hangs for long.
REQUEST_TIMEOUT = 4.0

_STAT_KEYS = ("harmless", "malicious", "suspicious", "undetected", "timeout", "confirmed-timeout", "failure", "type-unsupported")


class VirusTotalError(Exception):
    """A failed VirusTotal request with a user-facing Russian message."""

    def __init__(self, message: str, kind: str = "error", status: int | None = None):
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.status = status


class VirusTotalCancelled(VirusTotalError):
    def __init__(self):
        super().__init__("Запрос к VirusTotal отменён.", "cancelled")


def normalize_api_key(value) -> str:
    """Return a clean API key or an empty string for anything unusable."""
    if not isinstance(value, str):
        return ""
    cleaned = value.strip().strip("\"'").strip()
    cleaned = "".join(cleaned.split())
    if not cleaned or len(cleaned) > MAX_KEY_LEN or len(cleaned) < 16:
        return ""
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", cleaned):
        return ""
    return cleaned


def mask_api_key(value: str) -> str:
    key = normalize_api_key(value)
    if not key:
        return ""
    return f"…{key[-4:]}" if len(key) > 4 else "…"


def valid_sha256(value: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise VirusTotalCancelled()


def _short_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if reason is not None:
            return str(reason)
    text = str(exc).strip()
    return text or exc.__class__.__name__


def _ts(value) -> str:
    if isinstance(value, (int, float)) and value > 0:
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            return ""
    return ""


def _optional_int(value) -> int | None:
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _clean_stats(raw) -> dict[str, int]:
    raw = raw if isinstance(raw, dict) else {}
    return {key: int(raw.get(key) or 0) if isinstance(raw.get(key), (int, float)) and not isinstance(raw.get(key), bool) else 0
            for key in _STAT_KEYS}


def _normalize_detections(results) -> list[dict]:
    if not isinstance(results, dict):
        return []
    found: list[dict] = []
    for engine_key, entry in results.items():
        if not isinstance(entry, dict):
            continue
        category = str(entry.get("category") or "")
        result = entry.get("result")
        if category not in ("malicious", "suspicious") or not result:
            continue
        found.append({
            "engine": str(entry.get("engine_name") or engine_key),
            "category": category,
            "result": str(result)[:200],
            "version": str(entry.get("engine_version") or ""),
            "update": str(entry.get("engine_update") or ""),
            "method": str(entry.get("method") or ""),
        })
    found.sort(key=lambda d: (0 if d["category"] == "malicious" else 1, d["engine"].lower()))
    return found


def _parse_json(status: int, raw: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        raise VirusTotalError("VirusTotal вернул некорректный ответ (не JSON).", "bad_response", status) from None
    if not isinstance(data, dict):
        raise VirusTotalError("VirusTotal вернул неожиданный формат ответа.", "bad_response", status)
    return data


def _api_error_detail(raw: bytes) -> str:
    try:
        payload = json.loads(raw.decode("utf-8", "replace"))
        err = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(err, dict):
            return str(err.get("message") or err.get("code") or "")[:200]
    except Exception:
        pass
    return ""


def _http_error(status: int, raw: bytes, retry_after: str | None = None) -> VirusTotalError:
    detail = _api_error_detail(raw)
    if status == 401:
        return VirusTotalError(
            "Неверный ключ API VirusTotal (HTTP 401). Проверьте ключ в разделе «Настройки».",
            "auth", 401,
        )
    if status == 403:
        return VirusTotalError(
            "Доступ к VirusTotal запрещён (HTTP 403). Проверьте права ключа API.",
            "auth", 403,
        )
    if status == 404:
        return VirusTotalError("Файл не найден в базе VirusTotal.", "not_found", 404)
    if status == 429:
        extra = f" Повторите попытку через {retry_after} с." if retry_after and str(retry_after).isdigit() else ""
        return VirusTotalError(
            "Превышен лимит запросов VirusTotal (HTTP 429): публичный API разрешает 4 запроса в минуту "
            "и 500 в день." + extra, "rate_limit", 429,
        )
    if status == 413:
        return VirusTotalError("Файл слишком большой для загрузки в VirusTotal (HTTP 413).", "too_large", 413)
    if 500 <= status <= 599:
        return VirusTotalError(
            f"Сервер VirusTotal временно недоступен (HTTP {status}). Попробуйте позже.", "server", status,
        )
    suffix = f": {detail}" if detail else ""
    return VirusTotalError(f"VirusTotal отклонил запрос (HTTP {status}){suffix}.", "bad_request", status)


def _open(request: urllib.request.Request, timeout: float):
    """Thin wrapper around urlopen so tests can replace the network layer."""
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - fixed https endpoint


def _request(method: str, url: str, api_key: str, *, data: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: float = REQUEST_TIMEOUT,
             cancel: threading.Event | None = None) -> dict:
    _check_cancel(cancel)
    request_headers = {"x-apikey": api_key, "Accept": "application/json", "User-Agent": "totalityX"}
    if headers:
        request_headers.update(headers)
    try:
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    except ValueError as exc:
        raise VirusTotalError(f"Некорректный запрос к VirusTotal: {exc}", "bad_request") from None
    try:
        with _open(request, timeout) as response:
            status = int(getattr(response, "status", 200) or 200)
            raw = response.read()
    except urllib.error.HTTPError as exc:
        status = int(exc.code or 0)
        try:
            raw = exc.read()
        except Exception:
            raw = b""
        finally:
            try:
                exc.close()
            except Exception:  # noqa: BLE001 - closing the error response is best-effort
                pass
        retry_after = None
        try:
            retry_after = exc.headers.get("Retry-After") if exc.headers is not None else None
        except Exception:
            retry_after = None
        raise _http_error(status, raw or b"", retry_after) from None
    except VirusTotalError:
        raise
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
            raise VirusTotalError(f"Ошибка защищённого соединения с VirusTotal: {reason or exc}", "network") from None
        raise VirusTotalError(f"Не удалось подключиться к VirusTotal: {_short_error(exc)}", "network") from None
    return _parse_json(status, raw)


def _require_key(api_key: str) -> str:
    key = normalize_api_key(api_key)
    if not key:
        raise VirusTotalError("Ключ API VirusTotal не задан. Добавьте его в разделе «Настройки».", "auth")
    return key


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def normalize_file_report(payload: dict) -> dict:
    """Convert the ``data`` object of ``GET /files/{hash}`` into a report dict."""
    attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
    file_id = str(payload.get("id") or attrs.get("sha256") or "").lower()
    stats_raw = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
    stats = _clean_stats(stats_raw)
    results = attrs.get("last_analysis_results") if isinstance(attrs.get("last_analysis_results"), dict) else {}
    engines_total = len(results) if results else sum(stats.values())
    detections = _normalize_detections(results)
    votes_raw = attrs.get("total_votes") if isinstance(attrs.get("total_votes"), dict) else {}
    threat = attrs.get("popular_threat_classification") if isinstance(attrs.get("popular_threat_classification"), dict) else {}
    sig_raw = attrs.get("signature_info") if isinstance(attrs.get("signature_info"), dict) else {}
    names = [str(n) for n in (attrs.get("names") or []) if isinstance(n, str)][:10]
    tags = [str(t) for t in (attrs.get("tags") or []) if isinstance(t, str)][:12]
    signature_info = {str(k): str(v)[:200] for k, v in sig_raw.items()
                      if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip()}
    return {
        "found": True,
        "source": "lookup",
        "sha256": file_id or "0" * 64,
        "stats": stats,
        "engines_total": int(engines_total),
        "detections": detections,
        "names": names,
        "meaningful_name": str(attrs.get("meaningful_name") or ""),
        "type_description": str(attrs.get("type_description") or ""),
        "size": _optional_int(attrs.get("size")),
        "times_submitted": _optional_int(attrs.get("times_submitted")),
        "reputation": _optional_int(attrs.get("reputation")),
        "votes": {
            "harmless": int(votes_raw.get("harmless") or 0) if isinstance(votes_raw.get("harmless"), (int, float)) else 0,
            "malicious": int(votes_raw.get("malicious") or 0) if isinstance(votes_raw.get("malicious"), (int, float)) else 0,
        },
        "tags": tags,
        "threat_label": str(threat.get("suggested_threat_label") or ""),
        "signature_info": signature_info,
        "first_submission_date": _ts(attrs.get("first_submission_date")),
        "last_submission_date": _ts(attrs.get("last_submission_date")),
        "last_analysis_date": _ts(attrs.get("last_analysis_date")),
        "last_modification_date": _ts(attrs.get("last_modification_date")),
        "gui_url": GUI_FILE_URL.format(sha256=file_id or "0" * 64),
    }


def lookup_file(api_key: str, sha256: str, *, timeout: float = REQUEST_TIMEOUT,
                cancel: threading.Event | None = None) -> dict | None:
    """Look up a file report by SHA-256. Returns ``None`` when the file is unknown to VirusTotal."""
    key = _require_key(api_key)
    digest = (sha256 or "").strip().lower()
    if not valid_sha256(digest):
        raise VirusTotalError("Некорректный SHA-256 для запроса к VirusTotal.", "bad_request")
    try:
        payload = _request("GET", f"{API_BASE}/files/{digest}", key, timeout=timeout, cancel=cancel)
    except VirusTotalError as exc:
        if exc.kind == "not_found":
            return None
        raise
    data = payload.get("data")
    if not isinstance(data, dict):
        raise VirusTotalError("VirusTotal вернул неожиданный формат отчёта.", "bad_response")
    return normalize_file_report(data)


def _multipart_parts(fields: dict[str, str], filename: str, boundary: str) -> tuple[bytes, bytes]:
    chunks: list[str] = []
    for name, value in fields.items():
        chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n')
    safe = os.path.basename(filename or "file.bin") or "file.bin"
    safe = safe.replace('"', "_").replace("\r", "_").replace("\n", "_")
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    )
    prefix = "".join(chunks).encode("utf-8")
    suffix = f"\r\n--{boundary}--\r\n".encode("ascii")
    return prefix, suffix


def _upload_response(payload: dict, size: int) -> dict:
    data = payload.get("data")
    if not isinstance(data, dict):
        raise VirusTotalError("VirusTotal вернул неожиданный ответ на загрузку файла.", "bad_response")
    kind = str(data.get("type") or "")
    item_id = str(data.get("id") or "")
    if kind == "analysis" and item_id:
        return {"analysis_id": item_id, "file_id": "", "size": size}
    if kind == "file" and item_id:
        return {"analysis_id": "", "file_id": item_id, "size": size}
    raise VirusTotalError("VirusTotal не вернул идентификатор проверки файла.", "bad_response")


def get_upload_url(api_key: str, *, timeout: float = REQUEST_TIMEOUT,
                   cancel: threading.Event | None = None) -> str:
    key = _require_key(api_key)
    payload = _request("GET", f"{API_BASE}/files/upload_url", key, timeout=timeout, cancel=cancel)
    url = payload.get("data")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise VirusTotalError("VirusTotal вернул некорректный адрес для загрузки.", "bad_response")
    return url


def _stream_upload(url: str, api_key: str, path: str, filename: str, size: int, boundary: str,
                   timeout: float, cancel: threading.Event | None,
                   progress) -> dict:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise VirusTotalError("VirusTotal вернул некорректный адрес для загрузки.", "bad_response")
    prefix, suffix = _multipart_parts({}, filename, boundary)
    total_length = len(prefix) + size + len(suffix)
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                       context=ssl.create_default_context())
    status = 0
    raw = b""
    try:
        conn.putrequest("POST", target)
        conn.putheader("x-apikey", api_key)
        conn.putheader("Accept", "application/json")
        conn.putheader("User-Agent", "totalityX")
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_length))
        conn.endheaders()
        conn.send(prefix)
        sent = 0
        with open(path, "rb") as fh:
            while sent < size:
                _check_cancel(cancel)
                chunk = fh.read(min(UPLOAD_CHUNK, size - sent))
                if not chunk:
                    break
                conn.send(chunk)
                sent += len(chunk)
                if progress is not None:
                    try:
                        progress(sent, size)
                    except Exception:  # noqa: BLE001 - progress UI must never break upload
                        pass
        conn.send(suffix)
        response = conn.getresponse()
        status = int(response.status)
        raw = response.read()
    except VirusTotalCancelled:
        raise
    except (OSError, http.client.HTTPException, socket.timeout, TimeoutError) as exc:
        raise VirusTotalError(f"Не удалось загрузить файл в VirusTotal: {_short_error(exc)}", "network") from None
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    if status >= 400:
        raise _http_error(status, raw, None)
    return _upload_response(_parse_json(status, raw), size)


def upload_file(api_key: str, path: str, *, filename: str | None = None, progress=None,
                cancel: threading.Event | None = None, timeout: float = REQUEST_TIMEOUT,
                upload_url: str | None = None) -> dict:
    """Upload a file for analysis.

    Files up to 32 MB are sent directly to ``/files``; larger files (up to
    650 MB) are streamed to the URL returned by ``/files/upload_url``.
    """
    key = _require_key(api_key)
    _check_cancel(cancel)
    path = os.path.abspath(path)
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise VirusTotalError(f"Не удалось прочитать файл для отправки: {exc}", "file") from None
    if size > MAX_UPLOAD_BYTES:
        raise VirusTotalError(
            f"Файл больше {MAX_UPLOAD_BYTES // (1024 * 1024)} МБ — публичный API VirusTotal не принимает такие файлы.",
            "too_large",
        )
    name = filename or os.path.basename(path)
    boundary = f"----totalityX{uuid.uuid4().hex}"
    if size > DIRECT_UPLOAD_LIMIT:
        url = upload_url or get_upload_url(key, timeout=timeout, cancel=cancel)
        return _stream_upload(url, key, path, name, size, boundary, timeout, cancel, progress)
    chunks: list[bytes] = []
    read = 0
    try:
        with open(path, "rb") as fh:
            while True:
                _check_cancel(cancel)
                chunk = fh.read(UPLOAD_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
                read += len(chunk)
                if progress is not None:
                    try:
                        progress(read, size)
                    except Exception:  # noqa: BLE001
                        pass
    except VirusTotalCancelled:
        raise
    except OSError as exc:
        raise VirusTotalError(f"Не удалось прочитать файл для отправки: {exc}", "file") from None
    prefix, suffix = _multipart_parts({}, name, boundary)
    body = prefix + b"".join(chunks) + suffix
    payload = _request(
        "POST", f"{API_BASE}/files", key, data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(len(body))},
        timeout=timeout, cancel=cancel,
    )
    return _upload_response(payload, size)


def get_analysis(api_key: str, analysis_id: str, *, timeout: float = REQUEST_TIMEOUT,
                 cancel: threading.Event | None = None) -> dict:
    key = _require_key(api_key)
    if not analysis_id or not re.fullmatch(r"[A-Za-z0-9_\-=]+", analysis_id):
        raise VirusTotalError("Некорректный идентификатор проверки VirusTotal.", "bad_request")
    payload = _request("GET", f"{API_BASE}/analyses/{urllib.parse.quote(analysis_id, safe='')}", key,
                       timeout=timeout, cancel=cancel)
    data = payload.get("data")
    if not isinstance(data, dict):
        raise VirusTotalError("VirusTotal вернул неожиданный формат результата проверки.", "bad_response")
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    stats = _clean_stats(attrs.get("stats") if isinstance(attrs.get("stats"), dict) else {})
    results = attrs.get("results") if isinstance(attrs.get("results"), dict) else {}
    file_info = (payload.get("meta") or {}).get("file_info") if isinstance(payload.get("meta"), dict) else None
    file_info = file_info if isinstance(file_info, dict) else {}
    return {
        "status": str(attrs.get("status") or ""),
        "sha256": str(file_info.get("sha256") or "").lower(),
        "stats": stats,
        "engines_total": len(results) if results else sum(stats.values()),
        "detections": _normalize_detections(results),
    }


def _analysis_to_report(api_key: str, analysis: dict, sha256: str,
                        cancel: threading.Event | None) -> dict:
    """Prefer the full file report; fall back to the analysis result if it is not ready yet."""
    digest = sha256 or analysis.get("sha256") or ""
    result = None
    if valid_sha256(digest):
        try:
            result = lookup_file(api_key, digest, cancel=cancel)
        except VirusTotalCancelled:
            raise
        except VirusTotalError as exc:
            log.debug("VirusTotal file lookup after analysis failed: %s", exc.message)
            result = None
    if result is None:
        result = {
            "found": True, "source": "analysis", "sha256": digest or "0" * 64,
            "stats": analysis["stats"], "engines_total": analysis["engines_total"],
            "detections": analysis["detections"],
            "names": [], "meaningful_name": "", "type_description": "", "size": None,
            "times_submitted": None, "reputation": None, "votes": {"harmless": 0, "malicious": 0},
            "tags": [], "threat_label": "", "signature_info": {},
            "first_submission_date": "", "last_submission_date": "", "last_analysis_date": "",
            "last_modification_date": "",
            "gui_url": GUI_FILE_URL.format(sha256=digest or "0" * 64),
        }
    result["source"] = "upload"
    return result


def wait_for_analysis(api_key: str, analysis_id: str, sha256: str = "", *,
                      poll_interval: float = POLL_INTERVAL, max_wait: float = MAX_POLL_WAIT,
                      progress=None, cancel: threading.Event | None = None) -> dict:
    """Poll an analysis until it completes, then return the merged VirusTotal report."""
    key = _require_key(api_key)
    started = time.monotonic()
    polls = 0
    while True:
        _check_cancel(cancel)
        polls += 1
        if progress is not None:
            try:
                progress({"polls": polls, "elapsed": round(time.monotonic() - started, 1), "status": "polling"})
            except Exception:  # noqa: BLE001
                pass
        analysis = get_analysis(key, analysis_id, cancel=cancel)
        if analysis["status"] == "completed":
            return _analysis_to_report(key, analysis, sha256, cancel)
        elapsed = time.monotonic() - started
        if elapsed >= max_wait:
            raise VirusTotalError(
                f"VirusTotal не завершил проверку за {int(max_wait)} с. Файл принят — откройте отчёт на сайте "
                "VirusTotal позже.", "timeout",
            )
        delay = max(0.01, min(poll_interval, max_wait - elapsed))
        if cancel is not None:
            if cancel.wait(delay):
                raise VirusTotalCancelled()
        else:
            time.sleep(delay)
