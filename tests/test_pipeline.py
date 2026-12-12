import json

from dctrace.atlas import load_measurements_file, results_to_measurements
from dctrace.cli import main
from dctrace.cloud import parse_aws
from dctrace.geo import Measurement
from dctrace.pipeline import investigate

RIPESTAT = {"data": {"resource": "3.120.0.0/14", "asns": [{"asn": 16509, "holder": "AMAZON-02"}]}}
RDAP = {
    "name": "AMAZON-FRA",
    "country": "DE",
    "entities": [
        {
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Amazon.com, Inc."]]],
            "entities": [
                {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@amazonaws.com"]]]}
            ],
        }
    ],
}
PDB = {
    "/net": {"data": [{"id": 1418}]},
    "/netfac": {"data": [{"fac_id": 1}, {"fac_id": 2}]},
    "/fac": {"data": [
        {"id": 1, "name": "Equinix FR5", "city": "Frankfurt", "country": "DE",
         "latitude": 50.10, "longitude": 8.63},
        {"id": 2, "name": "Equinix DC2", "city": "Ashburn", "country": "US",
         "latitude": 39.02, "longitude": -77.46},
    ]},
}
GEOIP = {"data": {"located_resources": [{"locations": [
    {"country": "NL", "city": "Amsterdam", "latitude": 52.37, "longitude": 4.89, "covered_percentage": 100}
]}]}}
AWS = {"prefixes": [{"ip_prefix": "3.120.0.0/14", "region": "eu-central-1", "service": "EC2"}]}

FRA_MS = [
    Measurement("fra", 50.12, 8.70, 0.8),
    Measurement("ams", 52.37, 4.90, 6.0),
    Measurement("par", 48.86, 2.35, 7.5),
    Measurement("mil", 45.46, 9.19, 8.0),
    Measurement("waw", 52.23, 21.01, 14.0),
]


def routes():
    pdb = {"peeringdb.com/api" + k: v for k, v in PDB.items()}
    return {"prefix-overview": RIPESTAT, "maxmind-geo-lite": GEOIP, "rdap.org": RDAP, **pdb}


def make_fetcher(fake):
    # Reihenfolge wichtig: /netfac vor /net matchen
    r = routes()
    ordered = {k: r[k] for k in sorted(r, key=len, reverse=True)}
    return fake(ordered)


def test_full_investigation(fake):
    rep = investigate(
        "hxxp://c2[.]example/gate.php",
        make_fetcher(fake),
        resolver=lambda h: ["3.121.10.20"],
        cloud_ranges=parse_aws(AWS),
        measurements={"*": FRA_MS},
    )
    assert rep.host == "c2.example"
    (ip,) = rep.ips
    assert ip.info.asn == 16509 and ip.info.org == "Amazon.com, Inc."
    assert ip.info.abuse_email == "abuse@amazonaws.com"
    assert ip.cloud.region == "eu-central-1"
    assert ip.facilities[0].name == "Equinix FR5" and ip.facilities[0].inside_region
    assert "Latenz bestaetigt" in " ".join(ip.notes)
    assert "Equinix FR5" in ip.verdict
    assert ip.confidence > 0.9
    assert ip.location.source == "facility:single-facility" and "Equinix FR5" in ip.location.label
    assert ip.location.radius_km == 1.0
    json.dumps(rep.to_dict())  # serialisierbar


def test_private_ip_skipped(fake):
    rep = investigate("10.1.2.3", make_fetcher(fake), use_peeringdb=False)
    assert rep.ips[0].verdict == "nicht oeffentlich"


def test_network_errors_do_not_crash(fake):
    f = fake({"stat.ripe.net": RuntimeError("timeout"), "rdap.org": RuntimeError("timeout")})
    rep = investigate("185.199.108.7", f, use_peeringdb=True)
    ip = rep.ips[0]
    assert ip.info.errors and ip.verdict == "keine Zuordnung" and ip.confidence == 0
    assert ip.location is None


def test_rough_location_without_measurements_uses_cloud_region(fake):
    rep = investigate("3.121.10.20", make_fetcher(fake), cloud_ranges=parse_aws(AWS), use_peeringdb=False)
    loc = rep.ips[0].location
    assert loc.source == "cloud-region" and "Frankfurt" in loc.label
    assert abs(loc.lat - 50.11) < 0.1


def test_rough_location_without_measurements_uses_geoip_db(fake):
    rep = investigate("185.199.108.7", make_fetcher(fake), use_peeringdb=False)
    ip = rep.ips[0]
    assert ip.location.source == "geoip-db" and ip.location.label == "Amsterdam, NL"
    assert "Amsterdam" in ip.verdict and ip.confidence > 0


def test_rough_location_falls_back_to_rdap_country(fake):
    f = fake({"prefix-overview": RIPESTAT, "maxmind-geo-lite": {"data": {}}, "rdap.org": RDAP})
    ip = investigate("185.199.108.7", f, use_peeringdb=False).ips[0]
    assert ip.location.source == "rdap-country" and "DE" in ip.location.label


def test_unresolvable_domain(fake):
    rep = investigate("nx.example", fake({}), resolver=lambda h: [])
    assert rep.errors and not rep.ips


def test_atlas_results_to_measurements(fake):
    results = [
        {"prb_id": 1, "min": 5.0},
        {"prb_id": 1, "min": 4.0},
        {"prb_id": 2, "min": -1},
        {"prb_id": 3, "min": 9.0},
    ]
    f = fake({"atlas.ripe.net/api/v2/probes": {"results": [
        {"id": 1, "geometry": {"coordinates": [8.68, 50.11]}},
        {"id": 3, "geometry": {"coordinates": [4.9, 52.37]}},
    ]}})
    ms = sorted(results_to_measurements(results, f), key=lambda m: m.probe_id)
    assert [(m.probe_id, m.rtt_ms, m.lat) for m in ms] == [("1", 4.0, 50.11), ("3", 9.0, 52.37)]


def test_cli_locate(tmp_path, capsys):
    p = tmp_path / "m.json"
    rows = [{"probe_id": m.probe_id, "lat": m.lat, "lon": m.lon, "rtt_ms": m.rtt_ms} for m in FRA_MS]
    p.write_text(json.dumps(rows))
    assert len(load_measurements_file(p)) == 5
    assert main(["locate", str(p)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert 49 < out["lat"] < 51.5 and 7 < out["lon"] < 10


def test_traceroute_pins_facility_in_pipeline(fake):
    pdb = dict(PDB)
    pdb["/fac"] = {"data": PDB["/fac"]["data"] + [
        {"id": 3, "name": "Digital Realty FRA8", "city": "Frankfurt", "country": "DE",
         "latitude": 50.1186, "longitude": 8.7315},
    ]}
    pdb["/netfac"] = {"data": [{"fac_id": 1}, {"fac_id": 2}, {"fac_id": 3}]}
    r = {"prefix-overview": RIPESTAT, "maxmind-geo-lite": GEOIP, "rdap.org": RDAP,
         **{"peeringdb.com/api" + k: v for k, v in pdb.items()}}
    f = fake({k: r[k] for k in sorted(r, key=len, reverse=True)})
    rdns = {"192.0.2.7": "be2.cr3.fra8.transit.example"}.get
    rep = investigate("3.121.10.20", f, cloud_ranges=parse_aws(AWS), measurements={"*": FRA_MS},
                      hop_paths={"*": [["192.0.2.7", "3.121.10.20"]]}, rdns=rdns)
    ip = rep.ips[0]
    assert ip.pin.method == "traceroute-rdns"
    assert ip.location.source == "facility:traceroute-rdns" and ip.location.radius_km == 1.0
    assert "FRA8" in ip.verdict
