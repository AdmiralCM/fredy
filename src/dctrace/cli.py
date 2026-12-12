"""Kommandozeile: ``dctrace investigate`` und ``dctrace locate``."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .atlas import fetch_results, load_measurements_file, measure_with_atlas, results_to_measurements
from .cloud import load_ranges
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
        for f in r.facilities[:5]:
            dist = f"{f.distance_km:.0f} km" if f.distance_km is not None else "?"
            mark = "*" if f.inside_region else " "
            print(f"    {mark} RZ:      {f.name} ({f.city}, {f.country}) {dist}")
        for n in r.notes + i.errors:
            print(f"    - {n}")


def cmd_investigate(args: argparse.Namespace) -> int:
    fetcher = HttpFetcher()
    errors: list[str] = []
    ranges = [] if args.no_cloud else load_ranges(fetcher, errors)

    measurements = {}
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
                print(f"Starte RIPE-Atlas-Ping auf {ip} ({args.probes} Sonden) ...", file=sys.stderr)
                measurements[ip] = measure_with_atlas(ip, key, fetcher, probes=args.probes)

    report = investigate(
        args.indicator, fetcher, cloud_ranges=ranges, measurements=measurements,
        use_peeringdb=not args.no_peeringdb,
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
    inv.add_argument("--no-cloud", action="store_true", help="Cloud-Ranges nicht laden")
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
