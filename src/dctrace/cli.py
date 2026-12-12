"""Kommandozeile: ``dctrace investigate`` und ``dctrace locate``."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .atlas import (
    fetch_results,
    load_measurements_file,
    measure_with_atlas,
    nearby_probe_ids,
    results_to_measurements,
    traceroute_with_atlas,
)
from .cloud import DEFAULT_CACHE, load_ranges
from .geo import multilaterate
from .http import HttpFetcher
from .pipeline import Report, investigate
from .resolve import is_ip, resolve


def _print_report(report: Report) -> None:
    print(f"\nIndikator: {report.indicator}  (Host: {report.host})")
    for e in report.errors:
        print(f"  ! {e}")
    for r in report.ips:
        i = r.info
        print(f"\n  IP {r.ip}")
        print(f"    Urteil:     {r.verdict}")
        print(f"    Konfidenz:  {r.confidence:.0%}")
        if r.location:
            loc = r.location
            pos = f"{loc.lat:.3f}, {loc.lon:.3f} ±{loc.radius_km:.0f} km  " if loc.lat is not None else ""
            print(f"    Standort:   {pos}{loc.label}  [Quelle: {loc.source}]")
        if i.asn:
            print(f"    ASN:        AS{i.asn} {i.as_name or ''}  Prefix {i.prefix}")
        if i.network_name or i.org:
            print(f"    RDAP:       {i.network_name or ''} / {i.org or ''} [{i.country or '?'}]")
        if i.geo_lat is not None:
            print(f"    Geo-IP-DB:  {i.geo_city or '?'}, {i.geo_country or '?'} ({i.geo_lat}, {i.geo_lon})")
        if i.abuse_email:
            print(f"    Abuse:      {i.abuse_email}")
        if r.cloud:
            loc = f" ({r.cloud.region_location})" if r.cloud.region_location else ""
            print(f"    Cloud:      {r.cloud.provider} {r.cloud.region or ''}{loc} {r.cloud.prefix}")
        if r.geo:
            g = r.geo
            print(f"    Latenz-Geo: {g.lat:.3f}, {g.lon:.3f}  ±{g.radius_km:.0f} km "
                  f"({g.used_measurements} Messungen, Konfidenz {g.confidence:.0%})")
        if r.pin:
            print(f"    Pin:        {r.pin.method}, ±{r.pin.radius_km:.0f} km")
        for h in r.hop_hostnames[:5]:
            print(f"    Router:     {h}")
        for f in r.facilities[:5]:
            dist = f"{f.distance_km:.0f} km" if f.distance_km is not None else "?"
            mark = "*" if f.inside_region else " "
            print(f"    {mark} RZ:      {f.name} ({f.city}, {f.country}) {dist}")
        for n in r.notes + i.errors:
            print(f"    - {n}")


def cmd_investigate(args: argparse.Namespace) -> int:
    fetcher = HttpFetcher()
    errors: list[str] = []
    cache = None if args.no_cache else DEFAULT_CACHE
    ranges = [] if args.no_cloud else load_ranges(fetcher, errors, cache_dir=cache)

    measurements = {}
    hop_paths: dict[str, list[list[str]]] = {}
    if args.precise and not args.atlas:
        print("--precise braucht --atlas", file=sys.stderr)
        return 2
    if args.measurements:
        measurements["*"] = load_measurements_file(args.measurements)
    elif args.atlas_measurement:
        measurements["*"] = results_to_measurements(fetch_results(args.atlas_measurement, fetcher), fetcher)
    elif args.atlas:
        key = os.environ.get("RIPE_ATLAS_KEY")
        if not key:
            print("RIPE_ATLAS_KEY ist nicht gesetzt", file=sys.stderr)
            return 2
        for ip in resolve(args.indicator):
            if is_ip(ip) and ":" not in ip:
                if args.precise:
                    measurements[ip], hop_paths[ip] = _precise_atlas(ip, key, fetcher, ranges, args)
                else:
                    print(f"Starte RIPE-Atlas-Ping auf {ip} ({args.probes} Sonden) ...", file=sys.stderr)
                    measurements[ip] = measure_with_atlas(ip, key, fetcher, probes=args.probes)

    report = investigate(
        args.indicator, fetcher, cloud_ranges=ranges, measurements=measurements,
        use_peeringdb=not args.no_peeringdb, hop_paths=hop_paths,
    )
    report.errors += errors

    if args.save:
        from .store import save_json

        print(f"Gespeichert: {save_json(report, args.save)}", file=sys.stderr)
    if args.supabase:
        from .store import save_supabase

        save_supabase(report)
        print("In Supabase gespeichert", file=sys.stderr)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_report(report)
    return 0


def _precise_atlas(ip: str, key: str, fetcher: HttpFetcher, ranges, args) -> tuple[list, list]:
    """Dreistufig auf Gebaeude-Genauigkeit:

    1. Grobposition ohne Messung (Cloud-Region/Geo-IP) oder weltweiter Ping.
    2. Ping von Sonden im Umkreis dieser Position: nahe Sonden liefern
       RTTs unter 1 ms und damit Radien von wenigen km bis zig km.
    3. Traceroute von den naechsten Sonden: Router-Namen vor dem Ziel
       verraten oft das konkrete Rechenzentrum.
    """
    ms = []
    rough = investigate(ip, fetcher, cloud_ranges=ranges, use_peeringdb=False).ips[0].location
    if rough is None or rough.lat is None:
        print(f"[1/3] Weltweiter Ping auf {ip} ...", file=sys.stderr)
        ms = measure_with_atlas(ip, key, fetcher, probes=args.probes)
        est = multilaterate(ms)
        if est is None:
            return ms, []
        lat, lon, radius = est.lat, est.lon, est.radius_km
    else:
        lat, lon, radius = rough.lat, rough.lon, rough.radius_km
        print(f"[1/3] Grobposition {rough.label} (±{radius:.0f} km, {rough.source})", file=sys.stderr)

    probe_ids = nearby_probe_ids(lat, lon, max(radius * 1.5, 100.0), fetcher, limit=args.probes)
    if probe_ids:
        print(f"[2/3] Ping von {len(probe_ids)} Sonden im Umkreis ...", file=sys.stderr)
        ms += measure_with_atlas(ip, key, fetcher, probe_ids=probe_ids)
    nearest = [int(m.probe_id) for m in sorted(ms, key=lambda m: m.rtt_ms)[:5]]
    paths: list[list[str]] = []
    if nearest:
        print(f"[3/3] Traceroute von den {len(nearest)} naechsten Sonden ...", file=sys.stderr)
        paths = traceroute_with_atlas(ip, key, fetcher, nearest)
    return ms, paths


def cmd_locate(args: argparse.Namespace) -> int:
    est = multilaterate(load_measurements_file(args.measurements))
    if est is None:
        print("Keine verwertbaren Messungen", file=sys.stderr)
        return 1
    print(json.dumps(est.to_dict(), indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dctrace",
        description="Rechenzentren hinter Schadsoftware-Infrastruktur (C2-IPs/Domains) bestimmen.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    inv = sub.add_parser("investigate", help="Indikator (IP/Domain/URL) analysieren")
    inv.add_argument("indicator")
    src = inv.add_mutually_exclusive_group()
    src.add_argument("-m", "--measurements", help="JSON-Datei mit RTT-Messungen")
    src.add_argument("--atlas", action="store_true", help="neue RIPE-Atlas-Messung (RIPE_ATLAS_KEY)")
    src.add_argument("--atlas-measurement", type=int, help="bestehende RIPE-Atlas-Messung auswerten")
    inv.add_argument("--probes", type=int, default=30)
    inv.add_argument("--precise", action="store_true",
                     help="mit --atlas: nahe Sonden + Traceroute, Ziel: konkretes Rechenzentrum (~1 km)")
    inv.add_argument("--no-cloud", action="store_true", help="Cloud-Ranges nicht laden")
    inv.add_argument("--no-cache", action="store_true", help="Cloud-Ranges nicht zwischenspeichern")
    inv.add_argument("--no-peeringdb", action="store_true", help="PeeringDB nicht abfragen")
    inv.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    inv.add_argument("--save", metavar="DIR", help="Bericht als JSON in DIR ablegen")
    inv.add_argument("--supabase", action="store_true", help="in Supabase speichern (SUPABASE_URL/KEY)")
    inv.set_defaults(func=cmd_investigate)

    loc = sub.add_parser("locate", help="nur Multilateration aus einer Messdatei")
    loc.add_argument("measurements")
    loc.set_defaults(func=cmd_locate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
