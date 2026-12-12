"""Fuegt alle Schritte zu einem Bericht pro Indikator zusammen."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .cloud import CloudMatch, CloudRange, match_ip
from .enrich import IpInfo, enrich_ip
from .facilities import Facility, facilities_for_asn, rank_facilities
from .geo import GeoEstimate, Measurement, haversine_km, multilaterate
from .http import Fetcher
from .pinpoint import Pin, ReverseDns, last_hop_hostnames, pinpoint, system_rdns
from .resolve import Resolver, is_public, normalize_indicator, resolve, system_resolver


@dataclass
class Location:
    """Grobe Position, aus der besten verfuegbaren passiven Quelle."""

    lat: float | None
    lon: float | None
    radius_km: float | None
    source: str
    label: str

    def to_dict(self) -> dict:
        return {
            "lat": None if self.lat is None else round(self.lat, 4),
            "lon": None if self.lon is None else round(self.lon, 4),
            "radius_km": None if self.radius_km is None else round(self.radius_km, 1),
            "source": self.source,
            "label": self.label,
        }


# Typische Ungenauigkeit der Quellen (km), wenn keine Messung vorliegt
GEO_DB_RADIUS_KM = 250.0
CLOUD_REGION_RADIUS_KM = 100.0


@dataclass
class IpReport:
    ip: str
    info: IpInfo
    cloud: CloudMatch | None = None
    geo: GeoEstimate | None = None
    facilities: list[Facility] = field(default_factory=list)
    location: Location | None = None
    pin: Pin | None = None
    hop_hostnames: list[str] = field(default_factory=list)
    verdict: str = ""
    confidence: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 3),
            "location": self.location.to_dict() if self.location else None,
            "pin": self.pin.to_dict() if self.pin else None,
            "hop_hostnames": self.hop_hostnames,
            "info": self.info.to_dict(),
            "cloud": self.cloud.to_dict() if self.cloud else None,
            "geo": self.geo.to_dict() if self.geo else None,
            "facilities": [f.to_dict() for f in self.facilities[:10]],
            "notes": self.notes,
        }


@dataclass
class Report:
    indicator: str
    host: str
    created_at: str
    ips: list[IpReport] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator,
            "host": self.host,
            "created_at": self.created_at,
            "ips": [r.to_dict() for r in self.ips],
            "errors": self.errors,
        }


def rough_location(r: IpReport) -> Location | None:
    """Waehlt die genaueste Quelle, die ohne Zugriff aufs Rechenzentrum verfuegbar ist.

    Reihenfolge: konkretes Rechenzentrum (Pin) > Rechenzentrums-Kandidaten >
    Latenz-Multilateration > Cloud-Region > Geo-IP-Datenbank > Land laut RDAP.
    """
    p = r.pin
    if p and p.facility:
        f = p.facility
        return Location(p.lat, p.lon, p.radius_km, f"facility:{p.method}", f"{f.name}, {f.city}, {f.country}")
    if p and r.geo and p.radius_km < r.geo.radius_km:
        names = ", ".join(c.name for c in p.candidates[:4])
        return Location(p.lat, p.lon, p.radius_km, "facility-candidates", f"eines von: {names}")
    if r.geo:
        return Location(r.geo.lat, r.geo.lon, r.geo.radius_km, "latency", "Latenz-Multilateration")
    if r.cloud and r.cloud.region_lat is not None:
        return Location(r.cloud.region_lat, r.cloud.region_lon, CLOUD_REGION_RADIUS_KM, "cloud-region",
                        f"{r.cloud.provider} {r.cloud.region} ({r.cloud.region_location})")
    i = r.info
    if i.geo_lat is not None:
        label = ", ".join(x for x in (i.geo_city, i.geo_country) if x) or "Geo-IP"
        return Location(i.geo_lat, i.geo_lon, GEO_DB_RADIUS_KM, "geoip-db", label)
    if i.country:
        return Location(None, None, None, "rdap-country", f"Land {i.country} (nur Registry-Angabe)")
    return None


def _combine(r: IpReport) -> None:
    """Gesamturteil und Konfidenz aus den Einzelsignalen."""
    signals: list[float] = []
    parts: list[str] = []
    who = r.info.as_name or r.info.org or r.info.network_name
    if r.cloud:
        parts.append(f"{r.cloud.provider} {r.cloud.region or ''}".strip())
        signals.append(0.9)  # Anbieter-publizierte Ranges sind sehr verlaesslich
    elif who:
        parts.append(f"AS{r.info.asn} {who}" if r.info.asn else who)
        signals.append(0.6)
    if r.geo:
        signals.append(r.geo.confidence)
        if r.cloud and r.cloud.region_lat is not None:
            d = haversine_km(r.geo.lat, r.geo.lon, r.cloud.region_lat, r.cloud.region_lon)
            if d <= r.geo.radius_km:
                r.notes.append(f"Latenz bestaetigt Cloud-Region {r.cloud.region_location}")
                signals.append(0.9)
            else:
                r.notes.append(
                    f"Latenz-Schaetzung {d:.0f} km von Region {r.cloud.region_location} entfernt "
                    "(Anycast/CDN oder falsche Regionsangabe?)"
                )
                signals.append(0.2)
    r.location = rough_location(r)
    loc = r.location
    if loc and loc.source.startswith("facility:"):
        parts.append(f"Rechenzentrum {loc.label} (±{loc.radius_km:.0f} km)")
        signals.append(0.85 if loc.source == "facility:traceroute-rdns" else 0.6)
    elif loc and loc.source == "facility-candidates":
        parts.append(f"{loc.label} (±{loc.radius_km:.0f} km)")
    elif loc and loc.source == "cloud-region":
        parts.append(f"ca. {r.cloud.region_location} (±{loc.radius_km:.0f} km)")
    elif loc and loc.lat is not None:
        parts.append(f"ca. {loc.label} ({loc.lat:.2f},{loc.lon:.2f} ±{loc.radius_km:.0f} km, {loc.source})")
    elif loc:
        parts.append(loc.label)
    if not r.geo and r.info.geo_lat is not None and r.cloud is None:
        signals.append(0.3)  # Geo-IP-Datenbanken sind fuer Hosting oft nur grob richtig
    r.verdict = "; ".join(parts) or "keine Zuordnung"
    # Unabhaengige Signale: 1 - Produkt der Gegenwahrscheinlichkeiten, gedeckelt
    miss = 1.0
    for s in signals:
        miss *= 1.0 - 0.8 * s
    r.confidence = min(0.99, 1.0 - miss) if signals else 0.0


def investigate(
    indicator: str,
    fetcher: Fetcher,
    resolver: Resolver = system_resolver,
    cloud_ranges: list[CloudRange] | None = None,
    measurements: dict[str, list[Measurement]] | None = None,
    use_peeringdb: bool = True,
    hop_paths: dict[str, list[list[str]]] | None = None,
    rdns: ReverseDns = system_rdns,
) -> Report:
    """Analysiert einen Indikator (IP, Domain, URL).

    ``measurements`` ordnet einer IP ihre RTT-Messungen zu (Schluessel ``"*"``
    gilt fuer alle IPs, praktisch bei einer einzelnen Ziel-IP). ``hop_paths``
    enthaelt analog Traceroute-Pfade (Router-IPs) fuer die Rechenzentrums-Bestimmung.
    """
    host = normalize_indicator(indicator)
    report = Report(indicator, host, datetime.now(timezone.utc).isoformat())
    ips = resolve(indicator, resolver)
    if not ips:
        report.errors.append(f"{host} liess sich nicht aufloesen")
    measurements = measurements or {}
    for ip in ips:
        info = enrich_ip(ip, fetcher)
        r = IpReport(ip=ip, info=info)
        if not is_public(ip):
            r.notes.append("keine oeffentliche Adresse (privat/reserviert), Analyse uebersprungen")
            r.verdict = "nicht oeffentlich"
            report.ips.append(r)
            continue
        if cloud_ranges:
            r.cloud = match_ip(ip, cloud_ranges)
        ms = measurements.get(ip) or measurements.get("*")
        if ms:
            r.geo = multilaterate(ms)
        if use_peeringdb and info.asn:
            try:
                r.facilities = rank_facilities(facilities_for_asn(info.asn, fetcher), r.geo)
            except Exception as exc:
                r.notes.append(f"PeeringDB: {exc}")
        paths = (hop_paths or {}).get(ip) or (hop_paths or {}).get("*") or []
        r.hop_hostnames = last_hop_hostnames(paths, rdns, ip) if paths else []
        r.pin = pinpoint(r.facilities, r.geo, r.hop_hostnames)
        if r.pin:
            r.notes += r.pin.evidence
        _combine(r)
        report.ips.append(r)
    return report
