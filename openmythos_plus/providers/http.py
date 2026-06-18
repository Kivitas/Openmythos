from __future__ import annotations

import json
import time
import urllib.error
import urllib.request


# Retryable HTTP status codes (rate limit, server overload, gateway errors)
_RETRYABLE_CODES = {429, 500, 502, 503, 504}


def post_json(
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: int = 120,
    max_retries: int = 3,
    backoff_base: float = 2.0,
) -> dict:
    """POST JSON with exponential-backoff retry on transient errors.

    Args:
        url: Target URL.
        headers: Request headers.
        payload: JSON-serialisable request body.
        timeout: Per-attempt socket timeout in seconds.
        max_retries: Maximum number of retry attempts (not counting the first).
        backoff_base: Base for exponential backoff (seconds * 2^attempt).

    Returns:
        Parsed JSON response dict.

    Raises:
        RuntimeError: On non-retryable HTTP errors or exhausted retries.
    """
    data = json.dumps(payload).encode("utf-8")
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code not in _RETRYABLE_CODES or attempt == max_retries:
                body = exc.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"HTTP {exc.code}: {body}") from exc
            last_exc = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Request failed after {max_retries + 1} attempts: {exc}") from exc
            last_exc = exc

        wait = backoff_base * (2 ** attempt)
        time.sleep(wait)

    # Should not be reached, but satisfies type-checkers.
    raise RuntimeError(f"Request failed after {max_retries + 1} attempts") from last_exc
