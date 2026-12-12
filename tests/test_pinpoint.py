from dctrace.atlas import nearby_probe_ids, traceroute_hops
from dctrace.facilities import Facility, rank_facilities
from dctrace.geo import GeoEstimate
from dctrace.pinpoint import facility_codes, last_hop_hostnames, pinpoint

# Drei Frankfurter Rechenzentren wenige km auseinander, eins in Amsterdam
FACS = [
    Facility(1, "Equinix FR5 - Frankfurt, KleyerStrasse", "Frankfurt", "DE", 50.1008, 8.6302),
    Facility(2, "Digital Realty FRA8", "Frankfurt", "DE", 50.1186, 8.7315),
    Facility(3, "NTT Frankfurt 1 Data Center", "Frankfurt", "DE", 50.0941, 8.6512, clli="FRNKGE01"),
    Facility(4, "Equinix AM3", "Amsterdam", "NL", 52.3030, 4.9385),
]
FRA_EST = GeoEstimate(50.11, 8.68, 40.0, 0.7, 100, 1.0, 12)


def fresh():
    return [Facility(f.id, f.name, f.city, f.country, f.lat, f.lon, f.aka, f.clli) for f in FACS]


def test_facility_codes():
    assert "fr5" in facility_codes(FACS[0])
    assert "fra8" in facility_codes(FACS[1])
    assert "frnkge01" in facility_codes(FACS[2])


def test_router_names_pin_the_building():
    facs = rank_facilities(fresh(), FRA_EST)
    pin = pinpoint(facs, FRA_EST, ["ae3.cr1.fra8.example.net", "xe-0-1.core.example.net"])
    assert pin.method == "traceroute-rdns"
    assert pin.facility.name == "Digital Realty FRA8"
    assert pin.radius_km == 1.0


def test_ambiguous_returns_candidate_area():
    facs = rank_facilities(fresh(), FRA_EST)
    pin = pinpoint(facs, FRA_EST, ["core1.example.net"])
    assert pin.method == "candidates" and pin.facility is None
    assert {f.id for f in pin.candidates} == {1, 2, 3}
    assert pin.radius_km < 10  # deutlich enger als die 40 km der Latenz


def test_single_candidate_in_region():
    est = GeoEstimate(52.30, 4.94, 20.0, 0.7, 50, 1.0, 10)
    pin = pinpoint(rank_facilities(fresh(), est), est)
    assert pin.method == "single-facility" and pin.facility.id == 4


def test_no_estimate_no_pin():
    assert pinpoint(fresh(), None) is None


def test_last_hop_hostnames_skip_target_and_use_last_hops():
    paths = [["10.0.0.1", "192.0.2.1", "192.0.2.2", "192.0.2.3", "203.0.113.9"]]
    names = {"192.0.2.2": "ae1.fr5.example.net", "192.0.2.3": "edge.fr5.example.net"}
    got = last_hop_hostnames(paths, names.get, "203.0.113.9", depth=2)
    assert got == ["ae1.fr5.example.net", "edge.fr5.example.net"]


def test_atlas_traceroute_parsing():
    results = [{"result": [
        {"hop": 1, "result": [{"from": "10.0.0.1"}, {"from": "10.0.0.1"}]},
        {"hop": 2, "result": [{"x": "*"}]},
        {"hop": 3, "result": [{"from": "192.0.2.3"}]},
    ]}]
    assert traceroute_hops(results) == [["10.0.0.1", "192.0.2.3"]]


def test_nearby_probes(fake):
    f = fake({"probes": {"results": [{"id": 11}, {"id": 12}]}})
    assert nearby_probe_ids(50.1, 8.7, 150, f) == [11, 12]
    assert f.calls[0][1]["radius"] == "50.1,8.7:150"
