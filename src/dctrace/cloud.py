"""Abgleich mit den oeffentlich publizierten IP-Bereichen grosser Cloud-/Hosting-Anbieter."""

from __future__ import annotations

import csv
import io
import ipaddress
from dataclasses import asdict, dataclass

from .http import Fetcher

SOURCES = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
    "oracle": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
    "cloudflare_v4": "https://www.cloudflare.com/ips-v4",
    "cloudflare_v6": "https://www.cloudflare.com/ips-v6",
    "digitalocean": "https://digitalocean.com/geo/google.csv",
}

# Ungefaehre Standorte haeufiger Cloud-Regionen (Stadt-Ebene), um die
# Latenz-Schaetzung gegen die Regionsangabe des Anbieters zu pruefen.
REGION_COORDS: dict[str, tuple[float, float, str]] = {
    "us-east-1": (39.04, -77.49, "Ashburn, US"),
    "us-east-2": (39.96, -83.00, "Columbus, US"),
    "us-west-1": (37.35, -121.96, "San Jose, US"),
    "us-west-2": (45.84, -119.70, "Boardman, US"),
    "eu-central-1": (50.11, 8.68, "Frankfurt, DE"),
    "eu-west-1": (53.35, -6.26, "Dublin, IE"),
    "eu-west-2": (51.51, -0.13, "London, GB"),
    "eu-west-3": (48.86, 2.35, "Paris, FR"),
    "eu-north-1": (59.33, 18.07, "Stockholm, SE"),
    "ap-southeast-1": (1.35, 103.82, "Singapore, SG"),
    "ap-northeast-1": (35.68, 139.69, "Tokyo, JP"),
    "ap-south-1": (19.08, 72.88, "Mumbai, IN"),
    "sa-east-1": (-23.55, -46.63, "Sao Paulo, BR"),
    "europe-west1": (50.45, 3.82, "St. Ghislain, BE"),
    "europe-west3": (50.11, 8.68, "Frankfurt, DE"),
    "europe-west4": (53.44, 6.84, "Eemshaven, NL"),
    "us-central1": (41.26, -95.86, "Council Bluffs, US"),
    "us-east4": (39.04, -77.49, "Ashburn, US"),
    "asia-east1": (24.05, 120.52, "Changhua, TW"),
    "eu-frankfurt-1": (50.11, 8.68, "Frankfurt, DE"),
    "eu-amsterdam-1": (52.37, 4.90, "Amsterdam, NL"),
    "us-ashburn-1": (39.04, -77.49, "Ashburn, US"),
}


@dataclass
class CloudRange:
    provider: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    region: str | None = None
    service: str | None = None


@dataclass
class CloudMatch:
    provider: str
    prefix: str
    region: str | None
    service: str | None
    region_location: str | None = None
    region_lat: float | None = None
    region_lon: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def parse_aws(data: dict) -> list[CloudRange]:
    out = [
        CloudRange("aws", ipaddress.ip_network(p["ip_prefix"]), p.get("region"), p.get("service"))
        for p in data.get("prefixes", [])
    ]
    out += [
        CloudRange("aws", ipaddress.ip_network(p["ipv6_prefix"]), p.get("region"), p.get("service"))
        for p in data.get("ipv6_prefixes", [])
    ]
    return out


def parse_gcp(data: dict) -> list[CloudRange]:
    out = []
    for p in data.get("prefixes", []):
        net = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        if net:
            out.append(CloudRange("gcp", ipaddress.ip_network(net), p.get("scope"), p.get("service")))
    return out


def parse_oracle(data: dict) -> list[CloudRange]:
    out = []
    for region in data.get("regions", []):
        for c in region.get("cidrs", []):
            out.append(
                CloudRange("oracle", ipaddress.ip_network(c["cidr"]), region.get("region"),
                           ",".join(c.get("tags", [])) or None)
            )
    return out


def parse_plain(provider: str, text: str) -> list[CloudRange]:
    return [
        CloudRange(provider, ipaddress.ip_network(line.strip()))
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    ]


def parse_geofeed(provider: str, text: str) -> list[CloudRange]:
    """RFC 8805 Geofeed: prefix,country,region,city,postal"""
    out = []
    for row in csv.reader(io.StringIO(text)):
        if not row or row[0].startswith("#"):
            continue
        region = "/".join(x for x in row[1:4] if x) or None
        out.append(CloudRange(provider, ipaddress.ip_network(row[0].strip()), region))
    return out


def load_ranges(fetcher: Fetcher, errors: list[str] | None = None) -> list[CloudRange]:
    loaders = {
        "aws": lambda: parse_aws(fetcher.get_json(SOURCES["aws"])),
        "gcp": lambda: parse_gcp(fetcher.get_json(SOURCES["gcp"])),
        "oracle": lambda: parse_oracle(fetcher.get_json(SOURCES["oracle"])),
        "cloudflare": lambda: parse_plain("cloudflare", fetcher.get_text(SOURCES["cloudflare_v4"]))
        + parse_plain("cloudflare", fetcher.get_text(SOURCES["cloudflare_v6"])),
        "digitalocean": lambda: parse_geofeed("digitalocean", fetcher.get_text(SOURCES["digitalocean"])),
    }
    ranges: list[CloudRange] = []
    for name, load in loaders.items():
        try:
            ranges += load()
        except Exception as exc:
            if errors is not None:
                errors.append(f"cloud ranges {name}: {exc}")
    return ranges


def match_ip(ip: str, ranges: list[CloudRange]) -> CloudMatch | None:
    """Liefert den spezifischsten (laengsten) passenden Prefix."""
    addr = ipaddress.ip_address(ip)
    best: CloudRange | None = None
    for r in ranges:
        if addr.version == r.network.version and addr in r.network:
            if best is None or r.network.prefixlen > best.network.prefixlen:
                best = r
    if best is None:
        return None
    m = CloudMatch(best.provider, str(best.network), best.region, best.service)
    if best.region in REGION_COORDS:
        m.region_lat, m.region_lon, m.region_location = REGION_COORDS[best.region]
    return m
