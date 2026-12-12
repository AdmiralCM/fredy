"""Rechenzentren (Facilities) eines Netzbetreibers aus PeeringDB und Abgleich mit der Geo-Schaetzung."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .geo import GeoEstimate, haversine_km
from .http import Fetcher

PEERINGDB = "https://www.peeringdb.com/api"


@dataclass
class Facility:
    id: int
    name: str
    city: str | None
    country: str | None
    lat: float | None
    lon: float | None
    aka: str | None = None
    clli: str | None = None
    distance_km: float | None = None
    inside_region: bool | None = None
    score: float | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        if self.distance_km is not None:
            d["distance_km"] = round(self.distance_km, 1)
        if self.score is not None:
            d["score"] = round(self.score, 3)
        return d


def facilities_for_asn(asn: int, fetcher: Fetcher) -> list[Facility]:
    nets = fetcher.get_json(f"{PEERINGDB}/net", asn=asn).get("data", [])
    if not nets:
        return []
    net_id = nets[0]["id"]
    links = fetcher.get_json(f"{PEERINGDB}/netfac", net_id=net_id).get("data", [])
    fac_ids = sorted({link["fac_id"] for link in links})
    if not fac_ids:
        return []
    facs = fetcher.get_json(
        f"{PEERINGDB}/fac", id__in=",".join(str(i) for i in fac_ids)
    ).get("data", [])
    return [
        Facility(
            id=f["id"], name=f.get("name", "?"), city=f.get("city"), country=f.get("country"),
            lat=f.get("latitude"), lon=f.get("longitude"),
            aka=f.get("aka") or None, clli=f.get("clli") or None,
        )
        for f in facs
    ]


def rank_facilities(facs: list[Facility], estimate: GeoEstimate | None) -> list[Facility]:
    """Sortiert Facilities nach Naehe zur Latenz-Schaetzung.

    score = 1 im Schwerpunkt, faellt bis zum Rand der Region auf ~0.5 und
    danach weiter ab. Ohne Schaetzung bleibt die Reihenfolge erhalten.
    """
    if estimate is None:
        return facs
    for f in facs:
        if f.lat is None or f.lon is None:
            continue
        d = haversine_km(estimate.lat, estimate.lon, f.lat, f.lon)
        f.distance_km = d
        f.inside_region = d <= estimate.radius_km
        f.score = 1.0 / (1.0 + d / max(estimate.radius_km, 1.0))
    return sorted(facs, key=lambda f: -(f.score or 0.0))
