import pytest

from dctrace.resolve import is_public, normalize_indicator, resolve


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4", "1.2.3.4"),
        ("hxxp://evil[.]example/payload.bin", "evil.example"),
        ("https://Evil.Example:8443/x", "evil.example"),
        ("evil.example.", "evil.example"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("c2.example:4444", "c2.example"),
    ],
)
def test_normalize(raw, expected):
    assert normalize_indicator(raw) == expected


def test_resolve_ip_passthrough():
    assert resolve("8.8.8.8", resolver=lambda h: pytest.fail("no DNS for IPs")) == ["8.8.8.8"]


def test_resolve_domain_uses_resolver():
    def fake_dns(host):
        return ["203.0.113.5"] if host == "bad.example" else []

    assert resolve("hxxps://bad[.]example/x", resolver=fake_dns) == ["203.0.113.5"]


def test_is_public():
    assert is_public("8.8.8.8")
    assert not is_public("10.0.0.1")
    assert not is_public("192.168.1.1")
