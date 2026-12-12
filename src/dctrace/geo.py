"""Latenz-Multilateration (Constraint-Based Geolocation, CBG).

Idee: Ein Ping von einer Sonde mit bekannter Position zum Ziel liefert eine
Round-Trip-Time (RTT). Licht in Glasfaser legt ca. 200 km pro Millisekunde
zurueck, also kann das Ziel hoechstens ``rtt / 2 * 200 km`` von der Sonde
entfernt sein (``SPEED_KM_PER_MS``). Reale Leitungen sind laenger als die
Luftlinie, die Bedingung ist also eine sichere Obergrenze.

Jede Messung ergibt eine Kreisscheibe um die Sonde. Der Schnitt aller Scheiben
ist die Region, in der das Ziel liegen muss. Wir rastern die Erdoberflaeche,
behalten die Punkte, die alle Bedingungen erfuellen, und berechnen daraus
Schwerpunkt, Radius und eine Konfidenz.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

EARTH_RADIUS_KM = 6371.0
# Lichtgeschwindigkeit in Glasfaser ~ 200 km/ms (one-way). Das ist der
# physikalische Maximalwert: die Bedingung ist damit garantiert korrekt (das
# Ziel kann nicht weiter weg sein), nur eventuell zu grosszuegig.
SPEED_KM_PER_MS = 200.0


@dataclass(frozen=True)
class Measurement:
    """Eine RTT-Messung von einer Sonde mit bekannter Position."""

    probe_id: str
    lat: float
    lon: float
    rtt_ms: float

    @property
    def max_distance_km(self) -> float:
        return max(self.rtt_ms, 0.0) / 2.0 * SPEED_KM_PER_MS


@dataclass
class GeoEstimate:
    lat: float
    lon: float
    radius_km: float
    confidence: float
    feasible_points: int
    relaxation: float = 1.0
    used_measurements: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "lat": round(self.lat, 4),
            "lon": round(self.lon, 4),
            "radius_km": round(self.radius_km, 1),
            "confidence": round(self.confidence, 3),
            "feasible_points": self.feasible_points,
            "relaxation": round(self.relaxation, 3),
            "used_measurements": self.used_measurements,
            "notes": self.notes,
        }


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def _grid(lat_min: float, lat_max: float, lon_min: float, lon_max: float, step: float):
    lat = lat_min
    while lat <= lat_max + 1e-9:
        lon = lon_min
        while lon <= lon_max + 1e-9:
            yield lat, lon
            lon += step
        lat += step


def _bounding_box(ms: list[Measurement], scale: float) -> tuple[float, float, float, float]:
    """Engster Kasten um die kleinste Scheibe: der Schnitt liegt sicher darin."""
    tightest = min(ms, key=lambda m: m.max_distance_km)
    r = tightest.max_distance_km * scale
    dlat = math.degrees(r / EARTH_RADIUS_KM)
    lat_min = max(-90.0, tightest.lat - dlat)
    lat_max = min(90.0, tightest.lat + dlat)
    cos_lat = max(0.01, math.cos(math.radians(tightest.lat)))
    dlon = math.degrees(r / (EARTH_RADIUS_KM * cos_lat))
    if dlon >= 180 or lat_min <= -89 or lat_max >= 89:
        return lat_min, lat_max, -180.0, 180.0
    return lat_min, lat_max, tightest.lon - dlon, tightest.lon + dlon


def _feasible(ms: list[Measurement], scale: float, step: float) -> list[tuple[float, float]]:
    lat_min, lat_max, lon_min, lon_max = _bounding_box(ms, scale)
    pts = []
    for lat, lon in _grid(lat_min, lat_max, lon_min, lon_max, step):
        nlon = ((lon + 180) % 360) - 180
        if all(haversine_km(m.lat, m.lon, lat, nlon) <= m.max_distance_km * scale for m in ms):
            pts.append((lat, nlon))
    return pts


def _centroid(pts: list[tuple[float, float]]) -> tuple[float, float]:
    """Spherischer Schwerpunkt (robust ueber die Datumsgrenze)."""
    x = y = z = 0.0
    for lat, lon in pts:
        phi, lam = math.radians(lat), math.radians(lon)
        x += math.cos(phi) * math.cos(lam)
        y += math.cos(phi) * math.sin(lam)
        z += math.sin(phi)
    n = len(pts)
    x, y, z = x / n, y / n, z / n
    return math.degrees(math.atan2(z, math.hypot(x, y))), math.degrees(math.atan2(y, x))


def multilaterate(
    measurements: list[Measurement],
    step_deg: float | None = None,
    max_relaxation: float = 2.0,
) -> GeoEstimate | None:
    """Schaetzt die Position des Ziels aus RTT-Messungen.

    Gibt ``None`` zurueck, wenn keine verwertbaren Messungen vorhanden sind.
    Ist der Schnitt leer (z. B. wegen fehlerhafter Sondenpositionen), werden
    die Radien schrittweise vergroessert und das in ``relaxation`` vermerkt.
    """
    ms = [m for m in measurements if m.rtt_ms > 0]
    if not ms:
        return None

    tightest = min(m.max_distance_km for m in ms)
    if step_deg is None:
        # Rasterweite an die engste Bedingung anpassen (fein, aber begrenzt).
        step_deg = min(2.0, max(0.05, math.degrees(tightest / EARTH_RADIUS_KM) / 15))

    notes: list[str] = []
    scale = 1.0
    pts = _feasible(ms, scale, step_deg)
    while not pts and scale < max_relaxation:
        scale *= 1.15
        pts = _feasible(ms, scale, step_deg)
    if not pts:
        # Letzter Ausweg: Position der naechsten Sonde.
        m = min(ms, key=lambda m: m.rtt_ms)
        return GeoEstimate(
            m.lat, m.lon, m.max_distance_km, 0.05, 0, scale, len(ms),
            ["Messungen widerspruechlich, Schaetzung = naechste Sonde"],
        )
    if scale > 1.0:
        notes.append(f"Radien um Faktor {scale:.2f} gelockert (inkonsistente Messungen)")

    lat, lon = _centroid(pts)
    radius = max(haversine_km(lat, lon, p[0], p[1]) for p in pts)
    radius = max(radius, step_deg * 111.0 / 2)
    confidence = _confidence(radius, len(ms), scale)
    return GeoEstimate(lat, lon, radius, confidence, len(pts), scale, len(ms), notes)


def _confidence(radius_km: float, n: int, scale: float) -> float:
    """Heuristik: kleine Region, viele Messungen, keine Lockerung = hoch."""
    size = 1.0 / (1.0 + radius_km / 300.0)  # 300 km Radius -> 0.5
    count = 1.0 - math.exp(-n / 4.0)  # 4 Messungen -> 0.63, 12 -> 0.95
    penalty = 1.0 / scale**2
    return max(0.0, min(1.0, size * count * penalty))
