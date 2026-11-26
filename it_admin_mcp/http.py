"""HTTP helpers shared by the Okta, Jamf and Freshservice clients."""

from __future__ import annotations

import time
from email.utils import parsedate_to_datetime

import httpx

DEFAULT_TIMEOUT = httpx.Timeout(15.0, connect=5.0)
MAX_RATE_LIMIT_WAIT = 30  # seconds; never block an assistant for longer than this


class ApiError(RuntimeError):
    """An upstream API returned an error. The message never contains credentials."""


def send(client: httpx.Client, method: str, url: str, **kwargs) -> httpx.Response:
    """Send a request. If the API rate-limits us (HTTP 429), wait once and retry."""
    response = client.request(method, url, **kwargs)
    if response.status_code == 429:
        time.sleep(retry_delay(response))
        response = client.request(method, url, **kwargs)
    if response.is_error:
        raise ApiError(f"{method} {response.request.url.path} failed with HTTP {response.status_code}")
    return response


def retry_delay(response: httpx.Response) -> float:
    """Seconds to wait after a 429, from Retry-After or Okta's X-Rate-Limit-Reset header."""
    delay = 1.0
    retry_after = response.headers.get("Retry-After")
    reset = response.headers.get("X-Rate-Limit-Reset")
    if retry_after:
        if retry_after.isdigit():
            delay = float(retry_after)
        else:
            delay = parsedate_to_datetime(retry_after).timestamp() - time.time()
    elif reset and reset.isdigit():
        delay = float(reset) - time.time()
    return min(max(delay, 1.0), MAX_RATE_LIMIT_WAIT)


def next_link(response: httpx.Response, base_url: str) -> str | None:
    """Return the rel="next" pagination URL, but only if it stays on the same API host.

    Following a link to another host would send our API token there, so we refuse it.
    """
    url = response.links.get("next", {}).get("url")
    if url and not url.startswith(base_url.rstrip("/") + "/"):
        raise ApiError("Refusing to follow a pagination link to a different host")
    return url
