import pytest


class FakeFetcher:
    """Ersetzt das Netzwerk: URL-Teilstring -> Antwort (dict/list/str oder Exception)."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def _find(self, url):
        for key, value in self.routes.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                return value
        raise RuntimeError(f"no route for {url}")

    def get_json(self, url, **params):
        self.calls.append((url, params))
        value = self._find(url)
        return value(params) if callable(value) else value

    def get_text(self, url):
        self.calls.append((url, {}))
        return self._find(url)

    def post_json(self, url, payload, headers=None):
        self.calls.append((url, payload))
        return self._find(url)


@pytest.fixture
def fake():
    return FakeFetcher
