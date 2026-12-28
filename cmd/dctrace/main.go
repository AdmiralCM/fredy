// Command dctrace bestimmt Anbieter, Rechenzentrum und groben Standort hinter
// Malware-Indikatoren (C2-IPs, Domains, URLs) rein aus passiven, oeffentlichen Daten.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	dc "github.com/AdmiralCM/fredy/internal/dctrace"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "investigate":
		os.Exit(cmdInvestigate(os.Args[2:]))
	case "locate":
		os.Exit(cmdLocate(os.Args[2:]))
	case "sip":
		os.Exit(cmdSIP(os.Args[2:]))
	case "case":
		os.Exit(cmdCase(os.Args[2:]))
	case "abuse":
		os.Exit(cmdAbuse(os.Args[2:]))
	case "forensics":
		os.Exit(cmdForensics(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unbekanntes Kommando %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dctrace - Rechenzentren hinter Schadsoftware-Infrastruktur bestimmen

  dctrace investigate <IP|Domain|URL> [flags]   Indikator analysieren
  dctrace locate <messungen.json>               nur Multilateration
  dctrace sip <datei|-> [flags]                 Absender-IPs aus SIP-Nachrichten/PBX-Logs analysieren
  dctrace case <new|auth|add|verify|report> <ordner> [flags]   Fallakte mit Beweiskette, Behoerden-Report
  dctrace abuse <ordner> [flags]                Abuse-Meldungen entwerfen oder verschicken
  dctrace forensics <ordner> [flags]            autorisierten Server lokal auswerten (nur lesend)
  (Flags der letzten drei: dctrace case new -h, dctrace abuse -h, dctrace forensics -h)

investigate flags:
  -m FILE            JSON-Datei mit RTT-Messungen
  --atlas            neue RIPE-Atlas-Messung (RIPE_ATLAS_KEY)
  --atlas-id N       bestehende RIPE-Atlas-Messung auswerten
  --precise          mit --atlas: nahe Sonden + Traceroute, Ziel ~1 km
  --probes N         Sondenanzahl (Standard 30)
  --no-cloud         Cloud-Ranges nicht laden
  --no-cache         Cloud-Ranges nicht zwischenspeichern
  --no-peeringdb     PeeringDB nicht abfragen
  --json             Ausgabe als JSON
  --save DIR         Bericht als JSON in DIR ablegen
  --supabase         in Supabase speichern (SUPABASE_URL/KEY)
  --case ORDNER      Ergebnis samt Quellen-Hashes in die Fallakte aufnehmen

sip flags:
  --exclude LISTE    Netze/IPs ignorieren, z. B. die Server des eigenen Telefonanbieters
  --max N            hoechstens N IPs analysieren (Standard 10, haeufigste zuerst)
  --no-cloud, --no-cache, --no-peeringdb, --json, --save DIR, --case ORDNER  wie bei investigate
`)
}

func cmdInvestigate(args []string) int {
	fs := flag.NewFlagSet("investigate", flag.ExitOnError)
	measFile := fs.String("m", "", "JSON-Datei mit RTT-Messungen")
	useAtlas := fs.Bool("atlas", false, "neue RIPE-Atlas-Messung")
	atlasID := fs.Int("atlas-id", 0, "bestehende RIPE-Atlas-Messung")
	precise := fs.Bool("precise", false, "nahe Sonden + Traceroute (~1 km)")
	probes := fs.Int("probes", 30, "Sondenanzahl")
	noCloud := fs.Bool("no-cloud", false, "Cloud-Ranges nicht laden")
	noCache := fs.Bool("no-cache", false, "Cloud-Ranges nicht cachen")
	noPDB := fs.Bool("no-peeringdb", false, "PeeringDB nicht abfragen")
	asJSON := fs.Bool("json", false, "Ausgabe als JSON")
	save := fs.String("save", "", "Bericht in DIR ablegen")
	supa := fs.Bool("supabase", false, "in Supabase speichern")
	caseDir := fs.String("case", "", "Ergebnis in die Fallakte aufnehmen")
	parse(fs, args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Indikator fehlt")
		return 2
	}
	indicator := fs.Arg(0)
	kase, err := openOptionalCase(*caseDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	f := dc.NewHTTPFetcher()

	var errs []string
	var ranges []dc.CloudRange
	if !*noCloud {
		cache := dc.DefaultCacheDir()
		if *noCache || kase != nil { // fuer die Akte frisch laden, damit jede Quelle einen Hash hat
			cache = ""
		}
		ranges, errs = dc.LoadRanges(f, cache, 24*time.Hour)
	}

	opts := dc.Options{
		CloudRanges:  ranges,
		UsePeeringDB: !*noPDB,
		Measurements: map[string][]dc.Measurement{},
		HopPaths:     map[string][][]string{},
	}

	switch {
	case *measFile != "":
		ms, err := dc.LoadMeasurementsFile(*measFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		opts.Measurements["*"] = ms
	case *atlasID != 0:
		res, err := dc.FetchResults(*atlasID, f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		opts.Measurements["*"] = dc.ResultsToMeasurements(res, f)
	case *useAtlas:
		key := os.Getenv("RIPE_ATLAS_KEY")
		if key == "" {
			fmt.Fprintln(os.Stderr, "RIPE_ATLAS_KEY ist nicht gesetzt")
			return 2
		}
		for _, ip := range dc.Resolve(indicator, dc.SystemResolver) {
			if dc.IsIP(ip) {
				if *precise {
					ms, paths := preciseAtlas(ip, key, f, ranges, *probes)
					opts.Measurements[ip] = ms
					opts.HopPaths[ip] = paths
				} else {
					fmt.Fprintf(os.Stderr, "Starte RIPE-Atlas-Ping auf %s ...\n", ip)
					ms, _ := dc.MeasureWithAtlas(ip, key, f, *probes, nil, 5*time.Minute, 15*time.Second, time.Sleep)
					opts.Measurements[ip] = ms
				}
			}
		}
	}

	report := dc.Investigate(indicator, f, opts)
	report.Errors = append(report.Errors, errs...)
	report.Sources = append(report.Sources, f.Sources...)
	if kase != nil {
		if *measFile != "" {
			if _, err := kase.AddFile(dc.KindFile, *measFile, actorName(), nil); err != nil {
				return fail(err)
			}
		}
		if err := addToCase(kase, report); err != nil {
			fmt.Fprintln(os.Stderr, "case:", err)
			return 1
		}
	}

	if *save != "" {
		if path, err := dc.SaveJSON(report, *save); err != nil {
			fmt.Fprintln(os.Stderr, "save:", err)
		} else {
			fmt.Fprintln(os.Stderr, "Gespeichert:", path)
		}
	}
	if *supa {
		if err := dc.SaveSupabase(report, "", ""); err != nil {
			fmt.Fprintln(os.Stderr, "supabase:", err)
		} else {
			fmt.Fprintln(os.Stderr, "In Supabase gespeichert")
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printReport(report)
	}
	return 0
}

// preciseAtlas: Grobposition -> Ping von nahen Sonden -> Traceroute von den naechsten.
func preciseAtlas(ip, key string, f dc.Fetcher, ranges []dc.CloudRange, probes int) ([]dc.Measurement, [][]string) {
	rough := dc.Investigate(ip, f, dc.Options{CloudRanges: ranges}).IPs[0].Location
	var lat, lon, radius float64
	var ms []dc.Measurement
	if rough == nil || rough.Lat == nil {
		fmt.Fprintf(os.Stderr, "[1/3] Weltweiter Ping auf %s ...\n", ip)
		ms, _ = dc.MeasureWithAtlas(ip, key, f, probes, nil, 5*time.Minute, 15*time.Second, time.Sleep)
		est := dc.Multilaterate(ms)
		if est == nil {
			return ms, nil
		}
		lat, lon, radius = est.Lat, est.Lon, est.RadiusKm
	} else {
		lat, lon, radius = *rough.Lat, *rough.Lon, *rough.RadiusKm
		fmt.Fprintf(os.Stderr, "[1/3] Grobposition %s (±%.0f km, %s)\n", rough.Label, radius, rough.Source)
	}
	ids, _ := dc.NearbyProbeIDs(lat, lon, max(radius*1.5, 100), f, probes)
	if len(ids) > 0 {
		fmt.Fprintf(os.Stderr, "[2/3] Ping von %d Sonden im Umkreis ...\n", len(ids))
		near, _ := dc.MeasureWithAtlas(ip, key, f, probes, ids, 5*time.Minute, 15*time.Second, time.Sleep)
		ms = append(ms, near...)
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].RTTms < ms[j].RTTms })
	var nearest []int
	for i := 0; i < len(ms) && i < 5; i++ {
		var id int
		_, _ = fmt.Sscanf(ms[i].ProbeID, "%d", &id)
		nearest = append(nearest, id)
	}
	var paths [][]string
	if len(nearest) > 0 {
		fmt.Fprintf(os.Stderr, "[3/3] Traceroute von den %d naechsten Sonden ...\n", len(nearest))
		paths, _ = dc.TracerouteWithAtlas(ip, key, f, nearest, 5*time.Minute, 15*time.Second, time.Sleep)
	}
	return ms, paths
}

func cmdLocate(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Messdatei fehlt")
		return 2
	}
	ms, err := dc.LoadMeasurementsFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	est := dc.Multilaterate(ms)
	if est == nil {
		fmt.Fprintln(os.Stderr, "Keine verwertbaren Messungen")
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(est)
	return 0
}

func printReport(r *dc.Report) {
	fmt.Printf("\nIndikator: %s  (Host: %s)\n", r.Indicator, r.Host)
	for _, e := range r.Errors {
		fmt.Printf("  ! %s\n", e)
	}
	for _, ip := range r.IPs {
		i := ip.Info
		fmt.Printf("\n  IP %s\n", ip.IP)
		fmt.Printf("    Urteil:     %s\n", ip.Verdict)
		fmt.Printf("    Konfidenz:  %.0f%%\n", ip.Confidence*100)
		if ip.Location != nil {
			loc := ip.Location
			pos := ""
			if loc.Lat != nil {
				pos = fmt.Sprintf("%.3f, %.3f ±%.0f km  ", *loc.Lat, *loc.Lon, *loc.RadiusKm)
			}
			fmt.Printf("    Standort:   %s%s  [Quelle: %s]\n", pos, loc.Label, loc.Source)
		}
		if i.ASN != 0 {
			fmt.Printf("    ASN:        AS%d %s  Prefix %s\n", i.ASN, i.ASName, i.Prefix)
		}
		if i.NetworkName != "" || i.Org != "" {
			fmt.Printf("    RDAP:       %s / %s [%s]\n", i.NetworkName, i.Org, i.Country)
		}
		if i.GeoLat != nil {
			fmt.Printf("    Geo-IP-DB:  %s, %s (%.3f, %.3f)\n", i.GeoCity, i.GeoCountry, *i.GeoLat, *i.GeoLon)
		}
		if i.AbuseEmail != "" {
			fmt.Printf("    Abuse:      %s\n", i.AbuseEmail)
		}
		if ip.Cloud != nil {
			fmt.Printf("    Cloud:      %s %s %s\n", ip.Cloud.Provider, ip.Cloud.Region, ip.Cloud.Prefix)
		}
		if ip.Geo != nil {
			fmt.Printf("    Latenz-Geo: %.3f, %.3f  ±%.0f km (%d Messungen, Konfidenz %.0f%%)\n",
				ip.Geo.Lat, ip.Geo.Lon, ip.Geo.RadiusKm, ip.Geo.UsedMeasures, ip.Geo.Confidence*100)
		}
		if ip.Pin != nil {
			fmt.Printf("    Pin:        %s, ±%.0f km\n", ip.Pin.Method, ip.Pin.RadiusKm)
		}
		for _, h := range topN(ip.HopHostnames, 5) {
			fmt.Printf("    Router:     %s\n", h)
		}
		for k, fac := range ip.Facilities {
			if k >= 5 {
				break
			}
			dist := "?"
			if fac.DistanceKm != nil {
				dist = fmt.Sprintf("%.0f km", *fac.DistanceKm)
			}
			mark := " "
			if fac.InsideRegion {
				mark = "*"
			}
			fmt.Printf("    %s RZ:      %s (%s, %s) %s\n", mark, fac.Name, fac.City, fac.Country, dist)
		}
		for _, n := range append(append([]string{}, ip.Notes...), i.Errors...) {
			fmt.Printf("    - %s\n", n)
		}
	}
}

func topN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// cmdSIP zieht oeffentliche Absender-IPs aus SIP-Nachrichten oder PBX-Logs und
// analysiert sie wie investigate. Es wird nichts an den Anrufer gesendet.
func cmdSIP(args []string) int {
	fs := flag.NewFlagSet("sip", flag.ExitOnError)
	exclude := fs.String("exclude", "", "Netze/IPs ignorieren (kommagetrennt)")
	maxIPs := fs.Int("max", 10, "hoechstens N IPs analysieren")
	noCloud := fs.Bool("no-cloud", false, "Cloud-Ranges nicht laden")
	noCache := fs.Bool("no-cache", false, "Cloud-Ranges nicht cachen")
	noPDB := fs.Bool("no-peeringdb", false, "PeeringDB nicht abfragen")
	asJSON := fs.Bool("json", false, "Ausgabe als JSON")
	save := fs.String("save", "", "Berichte in DIR ablegen")
	caseDir := fs.String("case", "", "Ergebnisse in die Fallakte aufnehmen")
	parse(fs, args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Datei fehlt (oder - fuer stdin)")
		return 2
	}
	excl, err := dc.ParseCIDRList(*exclude)
	if err != nil {
		fmt.Fprintln(os.Stderr, "--exclude:", err)
		return 2
	}
	kase, err := openOptionalCase(*caseDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var in io.Reader = os.Stdin
	if fs.Arg(0) != "-" {
		fh, err := os.Open(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer fh.Close()
		in = fh
	}
	ev := dc.ParseSIP(in, excl)

	f := dc.NewHTTPFetcher()
	var errs []string
	var ranges []dc.CloudRange
	if !*noCloud && len(ev.Sources) > 0 {
		cache := dc.DefaultCacheDir()
		if *noCache || kase != nil { // fuer die Akte frisch laden, damit jede Quelle einen Hash hat
			cache = ""
		}
		ranges, errs = dc.LoadRanges(f, cache, 24*time.Hour)
	}
	opts := dc.Options{CloudRanges: ranges, UsePeeringDB: !*noPDB}
	var reports []*dc.Report
	shared := len(f.Sources) // Cloud-Listen gelten fuer alle Berichte
	for i, s := range ev.Sources {
		if i >= *maxIPs {
			break
		}
		start := len(f.Sources)
		r := dc.Investigate(s.IP, f, opts)
		r.Errors = append(r.Errors, errs...)
		r.Sources = append(append(r.Sources, f.Sources[:shared]...), f.Sources[start:]...)
		if kase != nil {
			if err := addToCase(kase, r); err != nil {
				fmt.Fprintln(os.Stderr, "case:", err)
				return 1
			}
		}
		reports = append(reports, r)
		if *save != "" {
			if path, err := dc.SaveJSON(r, *save); err != nil {
				fmt.Fprintln(os.Stderr, "save:", err)
			} else {
				fmt.Fprintln(os.Stderr, "Gespeichert:", path)
			}
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"sip": ev, "reports": reports})
		return 0
	}
	fmt.Printf("SIP-Nachrichten: %d, oeffentliche IPs: %d", ev.Messages, len(ev.Sources))
	if ev.Excluded > 0 {
		fmt.Printf(", %d Treffer per --exclude ignoriert", ev.Excluded)
	}
	fmt.Println()
	for _, s := range ev.Sources {
		ua := ""
		if len(s.UserAgents) > 0 {
			ua = "  UA: " + strings.Join(s.UserAgents, " | ")
		}
		fmt.Printf("  %-39s %4dx  [%s]%s\n", s.IP, s.Count, strings.Join(s.Where, ", "), ua)
	}
	if len(ev.Numbers) > 0 {
		fmt.Printf("Angezeigte Rufnummern: %s\n", strings.Join(ev.Numbers, ", "))
		fmt.Println("  Hinweis: Rufnummern sind frei faelschbar (CLI-Spoofing) und zeigen hoechstens den")
		fmt.Println("  zugeteilten Anbieter, nie ein Rechenzentrum. Fuer echte Rueckverfolgung: Anzeige erstatten.")
	}
	if len(ev.Sources) == 0 {
		fmt.Println("Keine oeffentlichen Absender-IPs gefunden. Kommen Anrufe ueber einen Telefonanbieter,")
		fmt.Println("sieht man nur dessen Server; der echte Absender ist dann nur ueber Anbieter/Behoerden ermittelbar.")
		return 0
	}
	if len(ev.Sources) > *maxIPs {
		fmt.Printf("(nur die %d haeufigsten IPs analysiert, --max erhoehen fuer mehr)\n", *maxIPs)
	}
	for _, r := range reports {
		printReport(r)
	}
	return 0
}
