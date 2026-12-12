"""IP-Anreicherung ueber oeffentliche Daten: ASN und Geo-IP (RIPEstat), RDAP."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .http import Fetcher

RIPESTAT = "https://stat.ripe.net/data"
RDAP_BOOTSTRAP = "https://rdap.org/ip/"


@dataclass
class IpInfo:
    ip: str
    asn: int | None = None
    as_name: str | None = None
    prefix: str | None = None
    network_name: str | None = None
    org: str | None = None
    country: str | None = None
    abuse_email: str | None = None
    geo_city: str | None = None
    geo_country: str | None = None
    geo_lat: float | None = None
    geo_lon: float | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def lookup_asn(ip: str, fetcher: Fetcher, info: IpInfo) -> None:
    data = fetcher.get_json(f"{RIPESTAT}/prefix-overview/data.json", resource=ip)
    d = data.get("data", {})
    info.prefix = d.get("resource")
    asns = d.get("asns") or []
    if asns:
        info.asn = asns[0].get("asn")
        info.as_name = asns[0].get("holder")


def _vcard_value(entity: dict, key: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not vcard or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if item and item[0] == key:
            return item[3] if isinstance(item[3], str) else None
    return None


def _walk_entities(entities: list[dict]):
    for e in entities or []:
        yield e
        yield from _walk_entities(e.get("entities", []))


def lookup_rdap(ip: str, fetcher: Fetcher, info: IpInfo) -> None:
    data = fetcher.get_json(RDAP_BOOTSTRAP + ip)
    info.network_name = data.get("name")
    info.country = info.country or data.get("country")
    for e in _walk_entities(data.get("entities", [])):
        roles = e.get("roles", [])
        if "abuse" in roles and not info.abuse_email:
            info.abuse_email = _vcard_value(e, "email")
        if ("registrant" in roles or "administrative" in roles) and not info.org:
            info.org = _vcard_value(e, "fn")


def lookup_geo(ip: str, fetcher: Fetcher, info: IpInfo) -> None:
    """Oeffentliche Geo-IP-Datenbank (MaxMind GeoLite ueber RIPEstat), ohne Kontakt zum Ziel."""
    data = fetcher.get_json(f"{RIPESTAT}/maxmind-geo-lite/data.json", resource=ip)
    for res in data.get("data", {}).get("located_resources", []):
        for loc in res.get("locations", []):
            if loc.get("latitude") is not None:
                info.geo_lat = float(loc["latitude"])
                info.geo_lon = float(loc["longitude"])
                info.geo_city = loc.get("city") or None
                info.geo_country = loc.get("country") or None
                return


def enrich_ip(ip: str, fetcher: Fetcher) -> IpInfo:
    info = IpInfo(ip=ip)
    for step in (lookup_asn, lookup_rdap, lookup_geo):
        try:
            step(ip, fetcher, info)
        except Exception as exc:  # Netzwerkfehler sollen den Lauf nicht abbrechen
            info.errors.append(f"{step.__name__}: {exc}")
    return info
