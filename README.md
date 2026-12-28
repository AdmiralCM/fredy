# dctrace – Rechenzentren hinter Schadsoftware-Infrastruktur finden

`dctrace` nimmt einen Indikator aus einer Malware-Analyse (C2-IP, Domain oder URL,
auch in entschärfter Schreibweise wie `hxxp://evil[.]com`) und bestimmt, **bei welchem
Anbieter und in welchem Rechenzentrum** die Infrastruktur wahrscheinlich steht. Das
Ergebnis enthält eine Konfidenz und den Abuse-Kontakt des Netzbetreibers, damit man
die Infrastruktur melden bzw. den Fall an Provider oder Behörden übergeben kann.

Das Tool arbeitet **ausschließlich passiv mit öffentlichen Daten**: DNS, Registry-Daten
(RIPEstat, RDAP), von Cloud-Anbietern veröffentlichte IP-Listen, PeeringDB und normale
Ping-/Traceroute-Messungen aus dem öffentlichen RIPE-Atlas-Netz. Es scannt, greift an
oder dringt in keine Systeme ein. Einzige Ausnahme von "nur öffentliche Daten" ist der
[Forensik-Modus](#forensik-modus-für-autorisierte-server): Er liest lokal auf einem Server,
für den eine Autorisierung in der Fallakte steht.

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

## Fallakte und Behörden-Report

Eine Fallakte ist ein Ordner mit allen Beweismitteln und einer Beweiskette (`custody.jsonl`).
Jeder Vorgang steht dort mit Zeit, Person und SHA-256 und ist mit dem vorherigen verkettet.

```bash
./dctrace case new fall-1 --title "C2 auf Mietserver" --examiner "Vorname Nachname" --ref "1 Js 23/26"
./dctrace investigate 'hxxp://c2-beispiel[.]com' --case fall-1   # Ergebnis + Quellen mit Abrufzeit und Hash
./dctrace case add fall-1 mitschnitt.pcap                        # eigene Beweismittel
./dctrace case verify fall-1                                     # Kette und alle Dateien prüfen
./dctrace case report fall-1                                     # HTML-Report, im Browser als PDF druckbar
```

Nach jedem `case`-Befehl zeigt das Tool die Prüfsumme der Kette. **Getrennt von der Akte
notieren** (z. B. per Mail an die Behörde): Wer die ganze Kette neu schreibt, fällt nur damit auf.
`case report` verweigert die Arbeit, wenn die Akte beschädigt ist.

## Abuse-Meldungen an den Hoster

```bash
./dctrace abuse fall-1 --observed "C2-Verkehr am 28.12.2026, 10:00 UTC" --log auszug.txt   # nur Entwurf (.eml)
export SMTP_HOST=... SMTP_USER=... SMTP_PASS=... DCTRACE_FROM="Name <mail@example.org>"
./dctrace abuse fall-1 --observed "..." --log auszug.txt --send                           # mit Rückfrage
```

Es entsteht eine Mail pro Abuse-Kontakt, auf Englisch oder mit `--lang de` auf Deutsch. Ohne
`--send` wird nichts verschickt. Mit `--send` zeigt das Tool jede Mail und fragt nach (`--yes`
überspringt das), verlangt TLS, legt die exakte Mail in der Akte ab und meldet dieselbe IP nicht
versehentlich doppelt. Hoster leiten Meldungen oft an ihren Kunden weiter. Liegt eine
richterliche Anordnung in der Akte, geht der Versand deshalb nur mit `--coordinated`, also
nach Abstimmung mit der Behörde.

## Forensik-Modus für autorisierte Server

Wertet einen Server **lokal, nur lesend und ohne Netzwerk** aus. Das geht nur mit einer gültigen
Autorisierung für genau diesen Hostnamen in der Fallakte:

| `--type` | Bedeutung | Pflichtangaben |
|---|---|---|
| `eigentum` | eigener Server | `--system`, `--by` |
| `einwilligung` | Freigabe des Betreibers | zusätzlich `--date`, `--doc` |
| `richterlich` | richterliche Anordnung | zusätzlich `--ref`, `--valid-until`, `--scope` |

```bash
./dctrace case auth fall-1 --type richterlich --system web01 --by "Amtsgericht Musterstadt" \
    --ref "2 Gs 45/26" --date 2026-12-20 --valid-until 2027-01-20 \
    --scope "Logdateien und Autostart" --doc beschluss.pdf
sudo ./dctrace forensics fall-1                            # laufendes System
sudo ./dctrace forensics fall-1 --root /mnt/abbild         # nur lesend eingehängtes Abbild (besser)
```

Geprüft werden SSH-Anmeldungen und Passwort-Rateversuche, Angriffsmuster in Webserver-Logs,
Autostart (Cron, systemd, `ld.so.preload`), Root-Konten, SSH-Schlüssel, Programme in temporären
Verzeichnissen und beim laufenden System Prozesse und offene Verbindungen. Jede gelesene Datei
wird gehasht. Gefundene IPs lassen sich mit `investigate --case` zurückverfolgen.

* Das Tool verschafft **keinen Zugang**. Es läuft nur dort, wo man sich schon rechtmäßig
  angemeldet hat, versteckt sich nicht und installiert nichts. Eine richterliche Anordnung
  richtet sich an Behörden. Privatpersonen berechtigt sie nicht, auf fremde Server zuzugreifen.
* Es prüft Vollständigkeit und Zeitraum der Autorisierung, nicht ihre Echtheit. Den im Beschluss
  erlaubten Umfang (`--scope`) dokumentiert es nur, einhalten muss ihn die bearbeitende Person.
* Lesen auf einem laufenden System kann Zugriffszeiten ändern. Gerichtsfester ist ein Abbild.
* systemd-Journal und Windows werden nicht ausgewertet. Funde sind Hinweise, keine Beweise.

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
| `sip.go` | Absender-IPs, Rufnummern und User-Agents aus SIP-Nachrichten und PBX-Logs ziehen |
| `resolve.go` | Indikator normalisieren (URL, Port, `[.]`), Domain per DNS auflösen, private IPs erkennen |
| `enrich.go` | ASN/Prefix und Geo-IP über RIPEstat, Netzname/Organisation/Abuse-Mail über RDAP |
| `cloud.go` | Offizielle IP-Range-Listen laden (mit 24h-Cache), längsten Prefix finden, Region → Koordinaten |
| `atlas.go` | RTT-Messungen aus JSON oder RIPE Atlas (Ping/Traceroute, nahe Sonden) |
| `geo.go` | Constraint-Based Geolocation (Multilateration) |
| `facilities.go` | Rechenzentren eines ASN aus PeeringDB, Ranking gegen die Geo-Region |
| `pinpoint.go` | Gebäude festnageln: Kandidaten in der Region, Standortcodes in Router-Namen |
| `pipeline.go` | Alles zusammenführen, Standort wählen, Signale zu Urteil und Konfidenz verrechnen |
| `store.go` | Bericht als JSON-Datei oder in Supabase (`supabase/schema.sql`) speichern |
| `case.go` | Fallakte und verkettete Beweiskette |
| `authorization.go` | Eigentum, Einwilligung oder richterliche Anordnung prüfen |
| `authority.go`, `authority.html` | Behörden-Report |
| `abuse.go` | Abuse-Mails bauen und verschicken |
| `forensics.go` | lokale Auswertung autorisierter Systeme |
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
