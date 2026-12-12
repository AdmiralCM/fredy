import math

from dctrace.geo import Measurement, haversine_km, multilaterate

TARGET = (50.11, 8.68)  # Frankfurt

PROBES = {
    "ams": (52.37, 4.90),
    "par": (48.86, 2.35),
    "lon": (51.51, -0.13),
    "waw": (52.23, 21.01),
    "mil": (45.46, 9.19),
    "cph": (55.68, 12.57),
    "vie": (48.21, 16.37),
}


def synth(target, inflation=1.4, extra_ms=1.0):
    """Realistische RTTs: Umweg-Faktor auf die Luftlinie plus etwas Verarbeitung."""
    out = []
    for pid, (lat, lon) in PROBES.items():
        d = haversine_km(lat, lon, *target)
        rtt = 2 * d * inflation / 200.0 + extra_ms
        out.append(Measurement(pid, lat, lon, rtt))
    return out


def test_haversine_known_distance():
    # Frankfurt - Berlin ~ 424 km
    assert math.isclose(haversine_km(50.11, 8.68, 52.52, 13.40), 424, rel_tol=0.02)


def test_measurement_distance_bound():
    assert Measurement("x", 0, 0, 10).max_distance_km == 1000


def test_target_inside_estimated_region():
    est = multilaterate(synth(TARGET))
    assert est is not None
    d = haversine_km(est.lat, est.lon, *TARGET)
    assert d <= est.radius_km
    assert est.relaxation == 1.0
    assert 0 < est.confidence <= 1


def test_close_probe_tightens_estimate():
    ms = synth(TARGET) + [Measurement("fra", 50.12, 8.70, 0.6)]
    est = multilaterate(ms)
    assert haversine_km(est.lat, est.lon, *TARGET) < 60
    assert est.radius_km < 80
    loose = multilaterate(synth(TARGET))
    assert est.confidence > loose.confidence


def test_inconsistent_measurements_are_relaxed():
    # Unmoeglich: 1 ms von Amsterdam UND 1 ms von Paris (480 km auseinander)
    ms = [Measurement("a", 52.37, 4.90, 2.0), Measurement("b", 48.86, 2.35, 2.0)]
    est = multilaterate(ms)
    assert est is not None
    assert est.relaxation > 1.0 or est.feasible_points == 0
    assert est.confidence < 0.3


def test_no_measurements():
    assert multilaterate([]) is None
    assert multilaterate([Measurement("x", 0, 0, 0)]) is None


def test_works_across_dateline():
    target = (-17.7, 178.0)  # Fidschi
    probes = [(-18.1, 178.4), (-16.5, 179.9), (-17.0, -179.5), (-18.5, 177.2)]
    ms = [
        Measurement(str(i), lat, lon, 2 * haversine_km(lat, lon, *target) * 1.3 / 200 + 0.5)
        for i, (lat, lon) in enumerate(probes)
    ]
    est = multilaterate(ms)
    assert haversine_km(est.lat, est.lon, *target) <= est.radius_km
