"""RTT-Messungen beschaffen: aus einer JSON-Datei oder ueber die RIPE Atlas API.

RIPE Atlas ist ein oeffentliches Messnetz mit >10.000 Sonden an bekannten
Orten. Wir verwenden nur normale Ping-Messungen (wenige Pakete), also nichts,
was das Ziel belastet oder angreift. Neue Messungen brauchen einen API-Key
und Credits; bestehende oeffentliche Messungen lassen sich ohne Key lesen.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .geo import Measurement
from .http import Fetcher

ATLAS = "https://atlas.ripe.net/api/v2"


def load_measurements_file(path: str | Path) -> list[Measurement]:
    """Format: [{"probe_id": "...", "lat": 50.1, "lon": 8.6, "rtt_ms": 3.2}, ...]"""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        Measurement(str(r.get("probe_id", i)), float(r["lat"]), float(r["lon"]), float(r["rtt_ms"]))
        for i, r in enumerate(raw)
    ]


def create_ping_measurement(
    target: str, api_key: str, fetcher: Fetcher, probes: int = 30, area: str = "WW", af: int = 4
) -> int:
    payload = {
        "definitions": [
            {
                "target": target,
                "af": af,
                "type": "ping",
                "packets": 3,
                "description": f"dctrace geolocation {target}",
            }
        ],
        "probes": [{"requested": probes, "type": "area", "value": area}],
        "is_oneoff": True,
    }
    res = fetcher.post_json(
        f"{ATLAS}/measurements/", payload, headers={"Authorization": f"Key {api_key}"}
    )
    return int(res["measurements"][0])


def fetch_results(measurement_id: int, fetcher: Fetcher) -> list[dict]:
    return fetcher.get_json(f"{ATLAS}/measurements/{measurement_id}/results/", format="json")


def probe_locations(probe_ids: list[int], fetcher: Fetcher) -> dict[int, tuple[float, float]]:
    out: dict[int, tuple[float, float]] = {}
    for i in range(0, len(probe_ids), 100):
        chunk = probe_ids[i : i + 100]
        data = fetcher.get_json(
            f"{ATLAS}/probes/", id__in=",".join(map(str, chunk)), page_size=100
        )
        for p in data.get("results", []):
            geo = p.get("geometry") or {}
            coords = geo.get("coordinates")
            if coords:
                out[int(p["id"])] = (float(coords[1]), float(coords[0]))
    return out


def results_to_measurements(results: list[dict], fetcher: Fetcher) -> list[Measurement]:
    best: dict[int, float] = {}
    for r in results:
        rtt = r.get("min")
        if rtt is None or rtt <= 0:
            continue
        pid = int(r["prb_id"])
        best[pid] = min(rtt, best.get(pid, float("inf")))
    locs = probe_locations(sorted(best), fetcher)
    return [
        Measurement(str(pid), locs[pid][0], locs[pid][1], rtt)
        for pid, rtt in best.items()
        if pid in locs
    ]


def measure_with_atlas(
    target: str,
    api_key: str,
    fetcher: Fetcher,
    probes: int = 30,
    wait_s: int = 300,
    poll_s: int = 15,
    sleep=time.sleep,
) -> list[Measurement]:
    mid = create_ping_measurement(target, api_key, fetcher, probes=probes)
    deadline = time.monotonic() + wait_s
    results: list[dict] = []
    while time.monotonic() < deadline:
        sleep(poll_s)
        results = fetch_results(mid, fetcher)
        if len(results) >= probes * 0.8:
            break
    return results_to_measurements(results, fetcher)
