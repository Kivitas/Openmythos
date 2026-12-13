from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit


_RETRYABLE_CODES = {429, 500, 502, 503, 504}
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class ProviderHTTPError(RuntimeError):
    def __init__(self, status: int):
        self.status = status
        message = {
            400: "The provider rejected the request. Check the model and generation settings.",
            401: "Check the API key.",
            402: "Check your provider account balance.",
            403: "Check your provider account permissions.",
            404: "The model or endpoint is unavailable.",
            429: "The provider rate limit was reached.",
        }.get(status, "The provider request failed.")
        super().__init__(f"HTTP {status}. {message}")


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Provider URLs are fixed. Do not forward credentials to a redirected URL.
        return None


def _retry_delay(retry_after: str | None, backoff: float) -> float:
    if retry_after:
        try:
            delay = int(retry_after)
        except ValueError:
            try:
                when = parsedate_to_datetime(retry_after)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                delay = (when - datetime.now(timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                delay = backoff
        return max(0.0, min(30.0, delay))
    return max(0.0, min(30.0, backoff))


def _request_json(
    url: str,
    headers: dict[str, str],
    payload: dict | None,
    timeout: int,
    max_retries: int,
    backoff_base: float,
) -> dict:
    parsed_url = urlsplit(url)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
    ):
        raise ValueError("Provider requests require an HTTPS endpoint without URL credentials.")
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    body = (
        json.dumps(payload, allow_nan=False).encode("utf-8")
        if payload is not None
        else None
    )
    request = urllib.request.Request(url, data=body, headers=headers)
    try:
        opener = urllib.request.build_opener(_NoRedirects)
    except OSError:
        raise RuntimeError("Could not initialize verified HTTPS for the provider.") from None

    for attempt in range(max_retries + 1):
        retry_after = None
        try:
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            if exc.headers is not None:
                retry_after = exc.headers.get("Retry-After")
            exc.close()
            if status not in _RETRYABLE_CODES or attempt == max_retries:
                raise ProviderHTTPError(status) from None
        except (OSError, http.client.HTTPException):
            if attempt == max_retries:
                raise RuntimeError(
                    f"Could not reach the provider after {attempt + 1} attempts."
                ) from None
        else:
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise RuntimeError("The provider response exceeded the size limit.")
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                raise RuntimeError("The provider returned invalid JSON.") from None
            if not isinstance(data, dict):
                raise RuntimeError("The provider returned an unexpected JSON response.")
            return data

        time.sleep(_retry_delay(retry_after, backoff_base * (2 ** attempt)))

    raise AssertionError("Provider retry loop exited without a result")


def post_json(
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: int = 120,
    max_retries: int = 3,
    backoff_base: float = 2.0,
) -> dict:
    """POST JSON, retrying transient errors with bounded backoff."""
    return _request_json(url, headers, payload, timeout, max_retries, backoff_base)


def get_json(url: str, *, timeout: int = 8) -> dict:
    """Fetch a public JSON resource with a short request timeout."""
    return _request_json(url, {"Accept": "application/json"}, None, timeout, 0, 0)
