package dctrace

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Gebaeudegenaue Bestimmung des Rechenzentrums.
//
// Latenz allein kommt physikalisch nicht auf 1 km (0,01 ms RTT ~ 1 km Glasfaser).
// Rechenzentren haben aber feste Koordinaten. Kandidaten sind die PeeringDB-
// Rechenzentren des ASN in der Latenz-Region; Standortcodes in den Router-Namen
// vor dem Ziel (Reverse-DNS, z. B. "fra8") nageln oft das Gebaeude fest.

const buildingRadiusKm = 1.0

var codeRe = regexp.MustCompile(`\b([a-z]{2,4}\d{1,3})\b`)

// ReverseDNS liefert den PTR-Namen einer IP (fuer Tests ersetzbar).
type ReverseDNS func(ip string) string

// SystemRDNS nutzt den System-Resolver.
func SystemRDNS(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimRight(names[0], ".")
}

// Pin ist das Ergebnis der gebaeudegenauen Bestimmung.
type Pin struct {
	Lat        float64   `json:"lat"`
	Lon        float64   `json:"lon"`
	RadiusKm   float64   `json:"radius_km"`
	Method     string    `json:"method"`
	Facility   *Facility `json:"facility"`
	Candidates []string  `json:"candidates"`
	Evidence   []string  `json:"evidence"`
}

func facilityCodes(f Facility) map[string]bool {
	text := strings.ToLower(strings.Join([]string{f.Name, f.Aka, f.Clli}, " "))
	out := map[string]bool{}
	for _, m := range codeRe.FindAllStringSubmatch(text, -1) {
		out[m[1]] = true
	}
	if f.Clli != "" {
		out[strings.ToLower(f.Clli)] = true
	}
	return out
}

var tokenSep = regexp.MustCompile(`[.\-_]`)

func hostnameTokens(h string) map[string]bool {
	out := map[string]bool{}
	for _, t := range tokenSep.Split(strings.ToLower(h), -1) {
		if t != "" {
			out[t] = true
		}
	}
	return out
}

// LastHopHostnames liefert die Reverse-DNS-Namen der letzten Router vor dem Ziel.
func LastHopHostnames(paths [][]string, rdns ReverseDNS, target string, depth int) []string {
	var names []string
	seen := map[string]bool{}
	for _, hops := range paths {
		var filtered []string
		for _, h := range hops {
			if h != target {
				filtered = append(filtered, h)
			}
		}
		if len(filtered) > depth {
			filtered = filtered[len(filtered)-depth:]
		}
		for _, ip := range filtered {
			if name := rdns(ip); name != "" && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}

// Pinpoint versucht, aus Kandidaten und Router-Namen das Gebaeude zu bestimmen.
func Pinpoint(facilities []Facility, est *GeoEstimate, hostnames []string) *Pin {
	if est == nil {
		return nil
	}
	var cands []Facility
	for _, f := range facilities {
		if f.InsideRegion && f.Lat != nil && f.Lon != nil {
			cands = append(cands, f)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	names := func(fs []Facility) []string {
		out := make([]string, len(fs))
		for i, f := range fs {
			out[i] = f.Name
		}
		return out
	}

	hits := map[int][]string{}
	for _, f := range cands {
		codes := facilityCodes(f)
		for _, h := range hostnames {
			for tok := range hostnameTokens(h) {
				if codes[tok] {
					hits[f.ID] = append(hits[f.ID], h)
					break
				}
			}
		}
	}
	if len(hits) == 1 {
		var fid int
		var ev []string
		for k, v := range hits {
			fid, ev = k, v
		}
		f := findFac(cands, fid)
		evidence := make([]string, len(ev))
		for i, h := range ev {
			evidence[i] = fmt.Sprintf("Router-Name %s passt zu %s", h, f.Name)
		}
		return &Pin{Lat: *f.Lat, Lon: *f.Lon, RadiusKm: buildingRadiusKm, Method: "traceroute-rdns",
			Facility: f, Candidates: names(cands), Evidence: evidence}
	}
	if len(cands) == 1 {
		f := cands[0]
		return &Pin{Lat: *f.Lat, Lon: *f.Lon, RadiusKm: buildingRadiusKm, Method: "single-facility",
			Facility: &f, Candidates: names(cands),
			Evidence: []string{fmt.Sprintf("einziges Rechenzentrum von AS in der Latenz-Region (%.0f km)", est.RadiusKm)}}
	}

	pool := cands
	if len(hits) > 0 {
		pool = nil
		for _, f := range cands {
			if _, ok := hits[f.ID]; ok {
				pool = append(pool, f)
			}
		}
	}
	var sumLat, sumLon float64
	for _, f := range pool {
		sumLat += *f.Lat
		sumLon += *f.Lon
	}
	lat, lon := sumLat/float64(len(pool)), sumLon/float64(len(pool))
	radius := buildingRadiusKm
	for _, f := range pool {
		if d := HaversineKm(lat, lon, *f.Lat, *f.Lon) + buildingRadiusKm; d > radius {
			radius = d
		}
	}
	return &Pin{Lat: lat, Lon: lon, RadiusKm: radius, Method: "candidates", Candidates: names(pool),
		Evidence: []string{fmt.Sprintf("%d Rechenzentren moeglich, Router-Namen nicht eindeutig", len(pool))}}
}

func findFac(fs []Facility, id int) *Facility {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}
