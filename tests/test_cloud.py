import json

from dctrace.cloud import (
    load_ranges,
    match_ip,
    parse_aws,
    parse_gcp,
    parse_geofeed,
    parse_oracle,
    parse_plain,
)

AWS = {
    "prefixes": [
        {"ip_prefix": "3.0.0.0/8", "region": "GLOBAL", "service": "AMAZON"},
        {"ip_prefix": "3.120.0.0/14", "region": "eu-central-1", "service": "EC2"},
    ],
    "ipv6_prefixes": [{"ipv6_prefix": "2a05:d014::/36", "region": "eu-central-1", "service": "EC2"}],
}


def test_longest_prefix_wins_and_region_coords():
    m = match_ip("3.121.1.1", parse_aws(AWS))
    assert m.provider == "aws" and m.region == "eu-central-1" and m.prefix == "3.120.0.0/14"
    assert m.region_location == "Frankfurt, DE"


def test_ipv6_and_no_match():
    ranges = parse_aws(AWS)
    assert match_ip("2a05:d014::1", ranges).region == "eu-central-1"
    assert match_ip("198.51.100.1", ranges) is None


def test_other_parsers():
    gcp = parse_gcp({"prefixes": [{"ipv4Prefix": "34.0.0.0/15", "scope": "europe-west3", "service": "GC"}]})
    ora = parse_oracle(
        {"regions": [{"region": "eu-frankfurt-1", "cidrs": [{"cidr": "129.159.0.0/16", "tags": ["OCI"]}]}]}
    )
    cf = parse_plain("cloudflare", "173.245.48.0/20\n103.21.244.0/22\n")
    do = parse_geofeed("digitalocean", "# comment\n104.131.0.0/18,US,US-NY,New York,10001\n")
    assert match_ip("34.1.2.3", gcp).region == "europe-west3"
    assert match_ip("129.159.1.1", ora).region_location == "Frankfurt, DE"
    assert match_ip("173.245.50.1", cf).provider == "cloudflare"
    assert match_ip("104.131.1.1", do).region == "US/US-NY/New York"


def test_load_ranges_tolerates_failures(fake):
    f = fake({"amazonaws": json.dumps(AWS), "gstatic": RuntimeError("down"), "oracle": '{"regions": []}',
              "cloudflare.com/ips-v4": "", "cloudflare.com/ips-v6": "", "digitalocean": ""})
    errors = []
    ranges = load_ranges(f, errors)
    assert len(ranges) == 3
    assert any("gcp" in e for e in errors)


def test_load_ranges_uses_cache(fake, tmp_path):
    import json as _json

    routes = {"amazonaws": _json.dumps(AWS), "gstatic": "{}", "oracle": "{}",
              "cloudflare.com/ips-v4": "", "cloudflare.com/ips-v6": "", "digitalocean": ""}
    f = fake(routes)
    first = load_ranges(f, cache_dir=tmp_path)
    n = len(f.calls)
    second = load_ranges(f, cache_dir=tmp_path)
    assert len(first) == len(second) == 3
    assert len(f.calls) == n  # zweiter Lauf komplett aus dem Cache
