"""Optionale Ablage der Berichte in Supabase (PostgREST) oder als JSON-Datei."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

from .pipeline import Report


def save_json(report: Report, directory: str | Path = "reports") -> Path:
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    safe = report.host.replace(":", "_").replace("/", "_")
    path = d / f"{safe}-{report.created_at[:19].replace(':', '')}.json"
    path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def save_supabase(report: Report, url: str | None = None, key: str | None = None) -> None:
    """Schreibt in die Tabelle ``investigations`` (siehe supabase/schema.sql)."""
    url = url or os.environ["SUPABASE_URL"]
    key = key or os.environ["SUPABASE_KEY"]
    rows = [
        {
            "indicator": report.indicator,
            "host": report.host,
            "ip": r.ip,
            "asn": r.info.asn,
            "as_name": r.info.as_name,
            "cloud_provider": r.cloud.provider if r.cloud else None,
            "cloud_region": r.cloud.region if r.cloud else None,
            "lat": r.geo.lat if r.geo else None,
            "lon": r.geo.lon if r.geo else None,
            "radius_km": r.geo.radius_km if r.geo else None,
            "verdict": r.verdict,
            "confidence": r.confidence,
            "report": r.to_dict(),
        }
        for r in report.ips
    ]
    if not rows:
        return
    resp = httpx.post(
        f"{url.rstrip('/')}/rest/v1/investigations",
        json=rows,
        headers={
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Prefer": "return=minimal",
        },
        timeout=15,
    )
    resp.raise_for_status()
