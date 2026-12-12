"""Minimaler HTTP-Client nur mit der Standardbibliothek (keine Zusatzpakete).

Tests ersetzen ihn durch einen Fake, der das ``Fetcher``-Protokoll erfuellt.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any, Protocol

USER_AGENT = "dctrace/0.1 (+passive threat-intel research tool)"


class Fetcher(Protocol):
    def get_json(self, url: str, **params: Any) -> Any: ...
    def get_text(self, url: str) -> str: ...
    def post_json(self, url: str, payload: Any, headers: dict | None = None) -> Any: ...


def request(method: str, url: str, body: bytes | None = None, headers: dict | None = None,
            timeout: float = 15.0) -> bytes:
    """HTTP-Anfrage; wirft ``urllib.error.HTTPError`` bei Status >= 400."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (nur https-URLs aus dem Code)
        return resp.read()


class HttpFetcher:
    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    @staticmethod
    def _url(url: str, params: dict) -> str:
        if not params:
            return url
        sep = "&" if "?" in url else "?"
        return url + sep + urllib.parse.urlencode(params)

    def get_json(self, url: str, **params: Any) -> Any:
        return json.loads(request("GET", self._url(url, params), timeout=self.timeout))

    def get_text(self, url: str) -> str:
        return request("GET", url, timeout=self.timeout).decode("utf-8", "replace")

    def post_json(self, url: str, payload: Any, headers: dict | None = None) -> Any:
        h = {"Content-Type": "application/json", **(headers or {})}
        raw = request("POST", url, json.dumps(payload).encode(), h, self.timeout)
        return json.loads(raw) if raw else None
