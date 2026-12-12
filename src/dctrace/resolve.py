"""Indikatoren normalisieren und Domains zu IP-Adressen aufloesen (normales DNS)."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlparse

Resolver = Callable[[str], list[str]]


def normalize_indicator(raw: str) -> str:
    """Akzeptiert IP, Domain oder URL (auch "entschaerft" wie hxxp://evil[.]com)."""
    s = raw.strip().lower()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")
    if "://" in s:
        s = urlparse(s).hostname or s
    s = s.split("/")[0]
    # Port entfernen (aber nicht bei IPv6 ohne Klammern)
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1:
        s = s.split(":")[0]
    return s.rstrip(".")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return []
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def resolve(indicator: str, resolver: Resolver = system_resolver) -> list[str]:
    host = normalize_indicator(indicator)
    if is_ip(host):
        return [host]
    return resolver(host)


def is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_global
