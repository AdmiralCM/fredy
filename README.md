# dctrace – Rechenzentren hinter Schadsoftware-Infrastruktur finden

`dctrace` nimmt einen Indikator aus einer Malware-Analyse (C2-IP, Domain oder URL,
auch in entschärfter Schreibweise wie `hxxp://evil[.]com`) und bestimmt, **bei welchem
Anbieter und in welchem Rechenzentrum** die Infrastruktur wahrscheinlich steht. Das
Ergebnis enthält eine Konfidenz und den Abuse-Kontakt des Netzbetreibers, damit man
die Infrastruktur melden bzw. den Fall an Provider oder Behörden übergeben kann.

Das Tool arbeitet **ausschließlich passiv mit öffentlichen Daten**: DNS, Registry-Daten
(RIPEstat, RDAP), von Cloud-Anbietern veröffentlichte IP-Listen, PeeringDB und normale
Ping-/Traceroute-Messungen aus dem öffentlichen RIPE-Atlas-Netz. Es scannt, greift an
oder dringt in keine Systeme ein.

Geschrieben in **Go**, ohne Laufzeit-Abhängigkeiten. Das Ergebnis ist eine einzige
Binary, die ohne Installation läuft.

## Bauen und benutzen

```bash
go build -o dctrace ./cmd/dctrace     # erzeugt eine eigenständige Binary

# Registry + Cloud-Ranges + PeeringDB
./dctrace investigate 'hxxp://c2-beispiel[.]com/gate.php'

# mit eigenen Latenzmessungen (siehe examples/frankfurt.json)
./dctrace investigate 203.0.113.10 -m examples/frankfurt.json

# Ziel ~1 km: Grobposition -> Ping von nahen Sonden -> Traceroute, Router-Namen -> Rechenzentrum
export RIPE_ATLAS_KEY=...
./dctrace investigate 203.0.113.10 --atlas --precise

# bestehende öffentliche Atlas-Messung auswerten (kein Key nötig)
./dctrace investigate 203.0.113.10 --atlas-id 12345678

# nur die Multilateration
./dctrace locate examples/frankfurt.json

# Ausgabe als JSON, Ablage als Datei oder in Supabase
./dctrace investigate 203.0.113.10 --json --save reports/
SUPABASE_URL=... SUPABASE_KEY=... ./dctrace investigate 203.0.113.10 --supabase
```

Für einen Einmal-Lauf ohne Binary geht auch `go run ./cmd/dctrace investigate ...`.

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

<<<<<<< HEAD
## VoIP: Absender von SIP-Anrufen zum Rechenzentrum zurückverfolgen

`dctrace sip` liest **rohe SIP-Nachrichten** (z. B. aus `sngrep`, Wireshark „Follow UDP Stream“
oder `sip set debug on` in Asterisk) und/oder **PBX-Logs** (Asterisk-Security-Log, fail2ban,
FreeSWITCH, Kamailio) der eigenen Telefonanlage. Es sammelt die öffentlichen Absender-IPs
(`Via`/`received`, `Contact`, `From`, `P-Asserted-Identity`, SDP `c=`/`o=`, IPs in Logzeilen)
und schickt jede davon durch dieselbe Analyse wie `investigate`. Zum Anrufer wird nichts gesendet.

```bash
./dctrace sip examples/sip-scanner.txt
./dctrace sip /var/log/asterisk/security --exclude 192.0.2.0/24   # Server des eigenen Anbieters ignorieren
sngrep -O - | ./dctrace sip -                                     # von stdin
```

**Was das kann und was nicht:**

| Fall | Ergebnis |
|---|---|
| Offene PBX / SIP-Port im Internet: Scanner, Passwort-Rateversuche, Toll-Fraud (`friendly-scanner`, `sipvicious` …) | Die Pakete kommen direkt vom Angreifer, meist von einem gemieteten Server. Anbieter, Rechenzentrum und Abuse-Kontakt sind gut bestimmbar. |
| Direkte SIP-Anrufe ohne Anbieter dazwischen | wie oben |
| Anruf über einen normalen Telefonanbieter (SIP-Trunk, Fritzbox, Handy) | Man sieht nur die Server des **eigenen** Anbieters. Den echten Absender können nur Anbieter bzw. Polizei/Staatsanwaltschaft ermitteln. |
| Angezeigte Rufnummer | Frei fälschbar (CLI-Spoofing). Sie wird angezeigt, aber nicht als Standort gewertet. |

Das Ergebnis ist immer ein Rechenzentrum bzw. Netzbetreiber, nie eine Person. Der nächste
Schritt ist eine Abuse-Meldung an den ausgegebenen Kontakt oder eine Anzeige
(Rufnummernmissbrauch in Deutschland zusätzlich an die Bundesnetzagentur melden).

=======
>>>>>>> origin/master
## Architektur

```
Indikator ──► Resolve ──► IP(s) ──┬─► EnrichIP     ASN, Prefix, Geo-IP (RIPEstat) · Netz, Org, Land, Abuse (RDAP)
                                  ├─► MatchIP       AWS, GCP, Oracle, Cloudflare, DigitalOcean: Anbieter + Region
                                  ├─► Multilaterate Latenz aus RTT-Messungen (Datei oder RIPE Atlas)
                                  ├─► Facilities    Rechenzentren des ASN (PeeringDB), nach Nähe sortiert
                                  └─► Pinpoint      Gebäude per Router-Namen + Kandidaten
                                          │
                                  pipeline ──► Standort ± Radius, Urteil, Konfidenz ──► CLI / JSON / Supabase
```

| Datei (`internal/dctrace`) | Aufgabe |
|---|---|
<<<<<<< HEAD
| `sip.go` | Absender-IPs, Rufnummern und User-Agents aus SIP-Nachrichten und PBX-Logs ziehen |
=======
>>>>>>> origin/master
| `resolve.go` | Indikator normalisieren (URL, Port, `[.]`), Domain per DNS auflösen, private IPs erkennen |
| `enrich.go` | ASN/Prefix und Geo-IP über RIPEstat, Netzname/Organisation/Abuse-Mail über RDAP |
| `cloud.go` | Offizielle IP-Range-Listen laden (mit 24h-Cache), längsten Prefix finden, Region → Koordinaten |
| `atlas.go` | RTT-Messungen aus JSON oder RIPE Atlas (Ping/Traceroute, nahe Sonden) |
| `geo.go` | Constraint-Based Geolocation (Multilateration) |
| `facilities.go` | Rechenzentren eines ASN aus PeeringDB, Ranking gegen die Geo-Region |
| `pinpoint.go` | Gebäude festnageln: Kandidaten in der Region, Standortcodes in Router-Namen |
| `pipeline.go` | Alles zusammenführen, Standort wählen, Signale zu Urteil und Konfidenz verrechnen |
| `store.go` | Bericht als JSON-Datei oder in Supabase (`supabase/schema.sql`) speichern |
| `cmd/dctrace` | Kommandozeile |

### Wie die Triangulierung funktioniert

Ein Ping von einer Sonde mit bekannter Position liefert eine Round-Trip-Time. Licht in
Glasfaser schafft etwa 200 km pro Millisekunde, also liegt das Ziel höchstens
`RTT / 2 × 200 km` von der Sonde entfernt. Jede Messung ergibt so eine Kreisscheibe.
`geo.go` rastert die Erdoberfläche, behält nur Punkte, die in **allen** Scheiben liegen,
und gibt Schwerpunkt, Radius und Konfidenz zurück. Widersprechen sich Messungen,
werden die Radien schrittweise gelockert und die Konfidenz gesenkt.

### Von ±100 km auf ±1 km

Latenz allein schafft physikalisch keinen Kilometer: 0,01 ms RTT entsprechen schon
1 km Glasfaser, Router-Verarbeitung schwankt stärker. Rechenzentren haben aber feste
Koordinaten. `--precise` versucht deshalb, das **Gebäude** zu bestimmen (`pinpoint.go`):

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

### Datensparsamkeit

Die Cloud-IP-Listen werden 24 h in `~/.cache/dctrace` zwischengespeichert
(`DCTRACE_CACHE`, `--no-cache`). Nach außen gehen nur die zu prüfende IP/Domain an
RIPEstat, RDAP und PeeringDB, sowie bei `--atlas` die Ziel-IP an RIPE Atlas.

### Grenzen

* Anycast-Adressen (Cloudflare, große DNS-Dienste) stehen an vielen Orten gleichzeitig,
  Latenz zeigt dann nur den nächsten Standort zur jeweiligen Sonde.
* Antwortet ein Ziel nicht auf Ping, liefert Atlas keine Werte. Dann bleiben Registry-
  und Cloud-Daten.
* PeeringDB kennt nur Rechenzentren, in denen ein Netz öffentlich peert.
* Die Konfidenz ist eine Heuristik, keine statistisch kalibrierte Wahrscheinlichkeit.

## Entwicklung

```bash
go test ./...
go vet ./...
```

Die Tests laufen komplett offline (das Netzwerk wird durch einen Fake ersetzt).
