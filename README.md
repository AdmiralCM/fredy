# dctrace – Rechenzentren hinter Schadsoftware-Infrastruktur finden

`dctrace` nimmt einen Indikator aus einer Malware-Analyse (C2-IP, Domain oder URL,
auch in entschärfter Schreibweise wie `hxxp://evil[.]com`) und bestimmt, **bei welchem
Anbieter und in welchem Rechenzentrum** die Infrastruktur wahrscheinlich steht. Das
Ergebnis enthält eine Konfidenz und den Abuse-Kontakt des Netzbetreibers, damit man
die Infrastruktur melden bzw. den Fall an Provider oder Behörden übergeben kann.

Das Tool arbeitet **ausschließlich passiv mit öffentlichen Daten**: DNS, Registry-Daten
(RIPEstat, RDAP), von Cloud-Anbietern veröffentlichte IP-Listen, PeeringDB und normale
Ping-Messungen aus dem öffentlichen RIPE-Atlas-Netz. Es scannt, greift an oder dringt
in keine Systeme ein.

## Grobe Ortung ohne Zugriff aufs Rechenzentrum

Für jede IP gibt `dctrace` einen **Standort mit Unsicherheitsradius** aus, ohne das
Ziel oder das Rechenzentrum anzufassen. Es nimmt automatisch die genaueste verfügbare
passive Quelle:

| Rang | Quelle | Typische Genauigkeit | Braucht |
|---|---|---|---|
| 1 | Konkretes Rechenzentrum (PeeringDB + Router-Namen aus Traceroute) | Gebäude, ~1 km | RTT-Messungen, ggf. Traceroute |
| 1b | Mehrere Rechenzentrums-Kandidaten in der Latenz-Region | wenige km | RTT-Messungen |
| 2 | Latenz-Multilateration | 10 – 300 km | RTT-Messungen |
| 3 | Cloud-Region laut Anbieter-IP-Liste | Stadt (~100 km) | nichts |
| 4 | Geo-IP-Datenbank (MaxMind GeoLite über RIPEstat) | Stadt/Region (~250 km) | nichts |
| 5 | Land laut RDAP | Land | nichts |

Schon ohne jede Messung liefert das Tool also eine grobe Position. Mit RIPE-Atlas-
Messungen wird daraus eine echte Triangulierung, die auch falsche Geo-IP-Einträge
aufdeckt.

## Schnellstart

`dctrace` braucht nur Python 3.10+, **keine Zusatzpakete**. Ohne Installation:

```bash
PYTHONPATH=src python3 -m dctrace investigate 203.0.113.10
```

oder installiert:

```bash
pip install -e .

# Registry + Cloud-Ranges + PeeringDB
dctrace investigate 'hxxp://c2-beispiel[.]com/gate.php'

# mit eigenen Latenzmessungen (siehe examples/frankfurt.json)
dctrace investigate 203.0.113.10 -m examples/frankfurt.json

# neue RIPE-Atlas-Messung (braucht API-Key mit Credits)
export RIPE_ATLAS_KEY=...
dctrace investigate 203.0.113.10 --atlas --probes 40

# Ziel ~1 km: Grobposition -> Ping von nahen Sonden -> Traceroute, Router-Namen -> Rechenzentrum
dctrace investigate 203.0.113.10 --atlas --precise

# bestehende öffentliche Atlas-Messung auswerten (kein Key nötig)
dctrace investigate 203.0.113.10 --atlas-measurement 12345678

# nur die Multilateration
dctrace locate examples/frankfurt.json

# Ausgabe als JSON, Ablage als Datei oder in Supabase
dctrace investigate 203.0.113.10 --json --save reports/
SUPABASE_URL=... SUPABASE_KEY=... dctrace investigate 203.0.113.10 --supabase
```

## Architektur

```
Indikator ──► resolve ──► IP(s) ──┬─► enrich      ASN, Prefix, Geo-IP (RIPEstat) · Netzname, Org, Land, Abuse (RDAP)
                                  ├─► cloud       AWS, GCP, Oracle, Cloudflare, DigitalOcean: Anbieter + Region
                                  ├─► geo         Latenz-Multilateration aus RTT-Messungen (Datei oder RIPE Atlas)
                                  └─► facilities  Rechenzentren des ASN (PeeringDB), sortiert nach Nähe zur Geo-Schätzung
                                          │
                                  pipeline ──► Standort ± Radius, Urteil, Konfidenz ──► CLI / JSON / Supabase
```

| Modul | Aufgabe |
|---|---|
| `resolve.py` | Indikator normalisieren (URL, Port, `[.]`), Domain per DNS auflösen, private IPs erkennen |
| `enrich.py` | ASN/Prefix und Geo-IP über RIPEstat, Netzname/Organisation/Abuse-Mail über RDAP (rdap.org) |
| `cloud.py` | Offizielle IP-Range-Listen laden, längsten passenden Prefix finden, Region auf Koordinaten abbilden |
| `atlas.py` | RTT-Messungen aus JSON laden oder per RIPE-Atlas-API (Ping, 3 Pakete) erzeugen und auslesen |
| `geo.py` | Constraint-Based Geolocation, siehe unten |
| `pinpoint.py` | Rechenzentrum festnageln: Kandidaten in der Region, Standortcodes in Router-Namen |
| `facilities.py` | Rechenzentren (Facilities) eines ASN aus PeeringDB, Ranking gegen die Geo-Region |
| `pipeline.py` | Alles zusammenführen, groben Standort wählen, Signale zu Urteil und Konfidenz verrechnen |
| `store.py` | Bericht als JSON-Datei oder in Supabase (`supabase/schema.sql`) speichern |
| `cli.py` | Kommandozeile |

### Wie die Triangulierung funktioniert

Ein Ping von einer Sonde mit bekannter Position liefert eine Round-Trip-Time. Licht in
Glasfaser schafft etwa 200 km pro Millisekunde, also liegt das Ziel höchstens
`RTT / 2 × 200 km` von der Sonde entfernt. Jede Messung ergibt so eine Kreisscheibe.
`geo.py` rastert die Erdoberfläche, behält nur Punkte, die in **allen** Scheiben liegen,
und gibt Schwerpunkt, Radius und Konfidenz zurück. Widersprechen sich Messungen
(z. B. falsche Sondenposition), werden die Radien schrittweise gelockert und die
Konfidenz entsprechend gesenkt. Eine Sonde im selben Rechenzentrum (RTT < 1 ms)
grenzt das Ziel auf wenige Kilometer ein.

Die Geo-Schätzung wird anschließend gegen zwei unabhängige Quellen geprüft:

* **Cloud-Region**: Stimmt die vom Anbieter angegebene Region mit der Latenz überein?
  Wenn nicht, deutet das auf Anycast/CDN oder eine falsche Angabe hin.
* **PeeringDB**: Welche der Rechenzentren, in denen das ASN präsent ist, liegen in der
  Region? Das beste Ergebnis wird als wahrscheinlicher Standort genannt.

### Von ±100 km auf ±1 km

Latenz allein schafft physikalisch keinen Kilometer: 0,01 ms RTT entsprechen schon
1 km Glasfaser, Router-Verarbeitung schwankt stärker. Rechenzentren haben aber feste
Koordinaten. `--precise` versucht deshalb, das **Gebäude** zu bestimmen (`pinpoint.py`):

1. Grobposition ohne Messung (Cloud-Region, Geo-IP) oder weltweiter Ping.
2. Ping von RIPE-Atlas-Sonden im Umkreis. Nahe Sonden liefern RTTs unter 1 ms und
   schrumpfen die Region auf eine Stadt.
3. Kandidaten sind die PeeringDB-Rechenzentren des ASN in dieser Region. Ist es nur
   eines, ist es der Standort (±1 km).
4. Sonst Traceroute von den nächsten Sonden: Die Router direkt vor dem Ziel tragen im
   Reverse-DNS oft Standortcodes (`ae1.cr2.fra8.example.net`). Passt ein Code zu genau
   einem Kandidaten, ist das Gebäude gefunden.

Bleibt es mehrdeutig, gibt das Tool die Kandidaten und das von ihnen abgedeckte Gebiet
aus, statt eine falsche Genauigkeit zu behaupten.

### Grenzen

* Anycast-Adressen (Cloudflare, große DNS-Dienste) stehen an vielen Orten gleichzeitig,
  Latenz zeigt dann nur den nächsten Standort zur jeweiligen Sonde.
* Antwortet ein Ziel nicht auf Ping, liefert Atlas keine Werte. Dann bleiben Registry-
  und Cloud-Daten.
* PeeringDB kennt nur Rechenzentren, in denen ein Netz öffentlich peert. Kleine Hoster
  können in einem Gebäude stehen, das dort nicht gelistet ist.
* Die Konfidenz ist eine Heuristik, keine statistisch kalibrierte Wahrscheinlichkeit.

## Entwicklung

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

Datensparsam: Die Cloud-IP-Listen werden 24 h in `~/.cache/dctrace` zwischengespeichert
(`DCTRACE_CACHE`, `--no-cache`). Nach außen gehen nur die zu prüfende IP/Domain an RIPEstat,
RDAP und PeeringDB, sowie bei `--atlas` die Ziel-IP an RIPE Atlas.

Die Tests laufen komplett offline (Netzwerk wird durch einen Fake ersetzt).
