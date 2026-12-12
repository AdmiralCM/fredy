"""Gebaeudegenaue Bestimmung: welches konkrete Rechenzentrum?

Latenz allein kommt physikalisch nicht auf 1 km: 0,01 ms RTT entsprechen schon
1 km Glasfaser, und Router-Verarbeitung schwankt um mehr. Ein Rechenzentrum hat
aber feste, bekannte Koordinaten. Gelingt es, das Gebaeude zu bestimmen, ist
der Standort auf ca. 1 km genau. Dafuer kombinieren wir:

1. Kandidaten: PeeringDB-Rechenzentren des ASN innerhalb der Latenz-Region.
2. Router-Namen: Die letzten Router vor dem Ziel (Traceroute von nahen
   oeffentlichen Sonden) tragen im Reverse-DNS oft Standortcodes wie
   ``ae1.cr2.fr5.example.net``. Passt ein Code zu genau einem Kandidaten,
   ist das Gebaeude gefunden.
3. Bleibt nur ein Kandidat in der Region, ist er der Standort.

Sonst wird ehrlich die Kandidatenliste mit dem Gebiet ausgegeben, das sie
abdecken.
"""

from __future__ import annotations

import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field

from .facilities import Facility
from .geo import GeoEstimate, haversine_km

BUILDING_RADIUS_KM = 1.0
CODE_RE = re.compile(r"\b([a-z]{2,4}\d{1,3})\b")

ReverseDns = Callable[[str], str | None]


def system_rdns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None


@dataclass
class Pin:
    lat: float
    lon: float
    radius_km: float
    method: str  # traceroute-rdns | single-facility | candidates
    facility: Facility | None = None
    candidates: list[Facility] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "lat": round(self.lat, 5),
            "lon": round(self.lon, 5),
            "radius_km": round(self.radius_km, 1),
            "method": self.method,
            "facility": self.facility.to_dict() if self.facility else None,
            "candidates": [f.name for f in self.candidates],
            "evidence": self.evidence,
        }


def facility_codes(f: Facility) -> set[str]:
    """Standortcodes aus Name/AKA/CLLI, z. B. 'Equinix FR5' -> {'fr5'}."""
    text = " ".join(x for x in (f.name, f.aka, f.clli) if x).lower()
    codes = set(CODE_RE.findall(text))
    if f.clli:
        codes.add(f.clli.lower())
    return codes


def hostname_tokens(hostname: str) -> set[str]:
    return {t for t in re.split(r"[.\-_]", hostname.lower()) if t}


def last_hop_hostnames(paths: list[list[str]], rdns: ReverseDns, target: str, depth: int = 3) -> list[str]:
    """Reverse-DNS der letzten Router vor dem Ziel (ohne das Ziel selbst)."""
    names: list[str] = []
    for hops in paths:
        hops = [h for h in hops if h != target][-depth:]
        for ip in hops:
            name = rdns(ip)
            if name and name not in names:
                names.append(name)
    return names


def pinpoint(
    facilities: list[Facility], estimate: GeoEstimate | None, hostnames: list[str] | None = None
) -> Pin | None:
    if estimate is None:
        return None
    cands = [f for f in facilities if f.inside_region and f.lat is not None and f.lon is not None]
    if not cands:
        return None

    hostnames = hostnames or []
    hits: dict[int, list[str]] = {}
    for f in cands:
        codes = facility_codes(f)
        for h in hostnames:
            if codes & hostname_tokens(h):
                hits.setdefault(f.id, []).append(h)
    if len(hits) == 1:
        fid, evidence = next(iter(hits.items()))
        f = next(c for c in cands if c.id == fid)
        return Pin(f.lat, f.lon, BUILDING_RADIUS_KM, "traceroute-rdns", f, cands,
                   [f"Router-Name {h} passt zu {f.name}" for h in evidence])

    if len(cands) == 1:
        f = cands[0]
        return Pin(f.lat, f.lon, BUILDING_RADIUS_KM, "single-facility", f, cands,
                   [f"einziges Rechenzentrum von AS in der Latenz-Region ({estimate.radius_km:.0f} km)"])

    pool = [c for c in cands if c.id in hits] if hits else cands
    lat = sum(c.lat for c in pool) / len(pool)
    lon = sum(c.lon for c in pool) / len(pool)
    radius = max(haversine_km(lat, lon, c.lat, c.lon) for c in pool) + BUILDING_RADIUS_KM
    evidence = [f"{len(pool)} Rechenzentren moeglich, Router-Namen nicht eindeutig"]
    return Pin(lat, lon, radius, "candidates", None, pool, evidence)
