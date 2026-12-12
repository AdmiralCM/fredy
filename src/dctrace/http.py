"""Kleiner HTTP-Wrapper, damit Tests das Netzwerk einfach ersetzen koennen."""

from __future__ import annotations

from typing import Any, Protocol

import httpx

USER_AGENT = "dctrace/0.1 (+passive threat-intel research tool)"


class Fetcher(Protocol):
    def get_json(self, url: str, **params: Any) -> Any: ...
    def get_text(self, url: str) -> str: ...
    def post_json(self, url: str, payload: dict, headers: dict | None = None) -> Any: ...


class HttpFetcher:
    def __init__(self, timeout: float = 15.0) -> None:
        self._client = httpx.Client(
            timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True
        )

    def get_json(self, url: str, **params: Any) -> Any:
        r = self._client.get(url, params=params or None)
        r.raise_for_status()
        return r.json()

    def get_text(self, url: str) -> str:
        r = self._client.get(url)
        r.raise_for_status()
        return r.text

    def post_json(self, url: str, payload: dict, headers: dict | None = None) -> Any:
        r = self._client.post(url, json=payload, headers=headers)
        r.raise_for_status()
        return r.json() if r.content else None
