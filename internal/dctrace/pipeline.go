package dctrace

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Location ist die grobe Position aus der besten verfuegbaren passiven Quelle.
type Location struct {
	Lat      *float64 `json:"lat"`
	Lon      *float64 `json:"lon"`
	RadiusKm *float64 `json:"radius_km"`
	Source   string   `json:"source"`
	Label    string   `json:"label"`
}

const (
	geoDBRadiusKm       = 250.0
	cloudRegionRadiusKm = 100.0
)

// IPReport fasst alle Signale zu einer IP zusammen.
type IPReport struct {
	IP           string       `json:"ip"`
	Verdict      string       `json:"verdict"`
	Confidence   float64      `json:"confidence"`
	Location     *Location    `json:"location"`
	Pin          *Pin         `json:"pin"`
	HopHostnames []string     `json:"hop_hostnames"`
	Info         *IPInfo      `json:"info"`
	Cloud        *CloudMatch  `json:"cloud"`
	Geo          *GeoEstimate `json:"geo"`
	Facilities   []Facility   `json:"facilities"`
	Notes        []string     `json:"notes"`
}

// Report ist das Gesamtergebnis fuer einen Indikator.
type Report struct {
	Indicator string     `json:"indicator"`
	Host      string     `json:"host"`
	CreatedAt string     `json:"created_at"`
	IPs       []IPReport `json:"ips"`
	Errors    []string   `json:"errors"`
	// Sources listet die abgefragten oeffentlichen Quellen (fuer den Behoerden-Report).
	Sources []SourceRecord `json:"sources,omitempty"`
}

// Options steuert eine Analyse.
type Options struct {
	Resolver    Resolver
	CloudRanges []CloudRange
	// Measurements ordnet einer IP ihre RTT-Messungen zu; Schluessel "*" gilt fuer alle.
	Measurements map[string][]Measurement
	// HopPaths enthaelt analog Traceroute-Pfade (Router-IPs) pro IP.
	HopPaths     map[string][][]string
	UsePeeringDB bool
	RDNS         ReverseDNS
}

func roughLocation(r *IPReport) *Location {
	ptr := func(v float64) *float64 { return &v }
	if p := r.Pin; p != nil && p.Facility != nil {
		f := p.Facility
		return &Location{Lat: ptr(p.Lat), Lon: ptr(p.Lon), RadiusKm: ptr(p.RadiusKm),
			Source: "facility:" + p.Method, Label: fmt.Sprintf("%s, %s, %s", f.Name, f.City, f.Country)}
	}
	if p := r.Pin; p != nil && r.Geo != nil && p.RadiusKm < r.Geo.RadiusKm {
		return &Location{Lat: ptr(p.Lat), Lon: ptr(p.Lon), RadiusKm: ptr(p.RadiusKm),
			Source: "facility-candidates", Label: "eines von: " + strings.Join(p.Candidates, ", ")}
	}
	if g := r.Geo; g != nil {
		return &Location{Lat: ptr(g.Lat), Lon: ptr(g.Lon), RadiusKm: ptr(g.RadiusKm),
			Source: "latency", Label: "Latenz-Multilateration"}
	}
	if c := r.Cloud; c != nil && c.RegionLat != nil {
		return &Location{Lat: c.RegionLat, Lon: c.RegionLon, RadiusKm: ptr(cloudRegionRadiusKm),
			Source: "cloud-region", Label: fmt.Sprintf("%s %s (%s)", c.Provider, c.Region, c.RegionLocation)}
	}
	if i := r.Info; i.GeoLat != nil {
		label := strings.Trim(strings.Join([]string{i.GeoCity, i.GeoCountry}, ", "), ", ")
		if label == "" {
			label = "Geo-IP"
		}
		return &Location{Lat: i.GeoLat, Lon: i.GeoLon, RadiusKm: ptr(geoDBRadiusKm), Source: "geoip-db", Label: label}
	}
	if r.Info.Country != "" {
		return &Location{Source: "rdap-country", Label: "Land " + r.Info.Country + " (nur Registry-Angabe)"}
	}
	return nil
}

func combine(r *IPReport) {
	var signals []float64
	var parts []string

	who := firstNonEmpty(r.Info.ASName, r.Info.Org, r.Info.NetworkName)
	if r.Cloud != nil {
		parts = append(parts, strings.TrimSpace(r.Cloud.Provider+" "+r.Cloud.Region))
		signals = append(signals, 0.9)
	} else if who != "" {
		if r.Info.ASN != 0 {
			parts = append(parts, fmt.Sprintf("AS%d %s", r.Info.ASN, who))
		} else {
			parts = append(parts, who)
		}
		signals = append(signals, 0.6)
	}
	if r.Geo != nil {
		signals = append(signals, r.Geo.Confidence)
		if r.Cloud != nil && r.Cloud.RegionLat != nil {
			d := HaversineKm(r.Geo.Lat, r.Geo.Lon, *r.Cloud.RegionLat, *r.Cloud.RegionLon)
			if d <= r.Geo.RadiusKm {
				r.Notes = append(r.Notes, "Latenz bestaetigt Cloud-Region "+r.Cloud.RegionLocation)
				signals = append(signals, 0.9)
			} else {
				r.Notes = append(r.Notes, fmt.Sprintf(
					"Latenz-Schaetzung %.0f km von Region %s entfernt (Anycast/CDN?)", d, r.Cloud.RegionLocation))
				signals = append(signals, 0.2)
			}
		}
	}

	r.Location = roughLocation(r)
	loc := r.Location
	switch {
	case loc != nil && strings.HasPrefix(loc.Source, "facility:"):
		parts = append(parts, fmt.Sprintf("Rechenzentrum %s (±%.0f km)", loc.Label, *loc.RadiusKm))
		if loc.Source == "facility:traceroute-rdns" {
			signals = append(signals, 0.85)
		} else {
			signals = append(signals, 0.6)
		}
	case loc != nil && loc.Source == "facility-candidates":
		parts = append(parts, fmt.Sprintf("%s (±%.0f km)", loc.Label, *loc.RadiusKm))
	case loc != nil && loc.Source == "cloud-region":
		parts = append(parts, fmt.Sprintf("ca. %s (±%.0f km)", r.Cloud.RegionLocation, *loc.RadiusKm))
	case loc != nil && loc.Lat != nil:
		parts = append(parts, fmt.Sprintf("ca. %s (%.2f,%.2f ±%.0f km, %s)",
			loc.Label, *loc.Lat, *loc.Lon, *loc.RadiusKm, loc.Source))
	case loc != nil:
		parts = append(parts, loc.Label)
	}
	if r.Geo == nil && r.Info.GeoLat != nil && r.Cloud == nil {
		signals = append(signals, 0.3)
	}

	r.Verdict = strings.Join(parts, "; ")
	if r.Verdict == "" {
		r.Verdict = "keine Zuordnung"
	}
	miss := 1.0
	for _, s := range signals {
		miss *= 1.0 - 0.8*s
	}
	if len(signals) == 0 {
		r.Confidence = 0
	} else {
		r.Confidence = math.Min(0.99, 1.0-miss)
	}
}

// Investigate analysiert einen Indikator (IP, Domain, URL).
func Investigate(indicator string, f Fetcher, opts Options) *Report {
	if opts.Resolver == nil {
		opts.Resolver = SystemResolver
	}
	if opts.RDNS == nil {
		opts.RDNS = SystemRDNS
	}
	host := NormalizeIndicator(indicator)
	report := &Report{Indicator: indicator, Host: host, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	ips := Resolve(indicator, opts.Resolver)
	if !IsIP(host) {
		report.Sources = append(report.Sources, SourceRecord{Time: report.CreatedAt, Method: "DNS",
			URL: host + " -> " + strings.Join(ips, ", ")})
	}
	if len(ips) == 0 {
		report.Errors = append(report.Errors, host+" liess sich nicht aufloesen")
	}
	for _, ip := range ips {
		r := IPReport{IP: ip, Info: EnrichIP(ip, f)}
		if !IsPublic(ip) {
			r.Notes = append(r.Notes, "keine oeffentliche Adresse, Analyse uebersprungen")
			r.Verdict = "nicht oeffentlich"
			report.IPs = append(report.IPs, r)
			continue
		}
		if len(opts.CloudRanges) > 0 {
			r.Cloud = MatchIP(ip, opts.CloudRanges)
		}
		ms := lookupMeas(opts.Measurements, ip)
		if len(ms) > 0 {
			r.Geo = Multilaterate(ms)
		}
		if opts.UsePeeringDB && r.Info.ASN != 0 {
			facs, err := FacilitiesForASN(r.Info.ASN, f)
			if err != nil {
				r.Notes = append(r.Notes, "PeeringDB: "+err.Error())
			} else {
				r.Facilities = RankFacilities(facs, r.Geo)
			}
		}
		paths := lookupPaths(opts.HopPaths, ip)
		if len(paths) > 0 {
			r.HopHostnames = LastHopHostnames(paths, opts.RDNS, ip, 3)
		}
		r.Pin = Pinpoint(r.Facilities, r.Geo, r.HopHostnames)
		if r.Pin != nil {
			r.Notes = append(r.Notes, r.Pin.Evidence...)
		}
		combine(&r)
		report.IPs = append(report.IPs, r)
	}
	return report
}

func lookupMeas(m map[string][]Measurement, ip string) []Measurement {
	if v, ok := m[ip]; ok {
		return v
	}
	return m["*"]
}

func lookupPaths(m map[string][][]string, ip string) [][]string {
	if v, ok := m[ip]; ok {
		return v
	}
	return m["*"]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
