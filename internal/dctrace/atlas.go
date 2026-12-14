package dctrace

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const atlas = "https://atlas.ripe.net/api/v2"

// LoadMeasurementsFile liest RTT-Messungen aus einer JSON-Datei.
func LoadMeasurementsFile(path string) ([]Measurement, error) {
	b, err := os.ReadFile(path) //nolint:gosec // vom Nutzer angegebener Pfad
	if err != nil {
		return nil, err
	}
	var ms []Measurement
	if err := json.Unmarshal(b, &ms); err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].ProbeID == "" {
			ms[i].ProbeID = strconv.Itoa(i)
		}
	}
	return ms, nil
}

func probeSpec(probes int, area string, probeIDs []int) []map[string]any {
	if len(probeIDs) > 0 {
		var ids []string
		for _, id := range probeIDs {
			ids = append(ids, strconv.Itoa(id))
		}
		return []map[string]any{{"requested": len(probeIDs), "type": "probes", "value": strings.Join(ids, ",")}}
	}
	return []map[string]any{{"requested": probes, "type": "area", "value": area}}
}

func createMeasurement(def map[string]any, spec []map[string]any, apiKey string, f Fetcher) (int, error) {
	payload := map[string]any{"definitions": []map[string]any{def}, "probes": spec, "is_oneoff": true}
	var resp struct {
		Measurements []int `json:"measurements"`
	}
	err := f.PostJSON(atlas+"/measurements/", payload, map[string]string{"Authorization": "Key " + apiKey}, &resp)
	if err != nil {
		return 0, err
	}
	if len(resp.Measurements) == 0 {
		return 0, fmt.Errorf("keine Messung erzeugt")
	}
	return resp.Measurements[0], nil
}

// CreatePing startet eine Ping-Messung (3 Pakete, one-off).
func CreatePing(target, apiKey string, f Fetcher, probes int, probeIDs []int) (int, error) {
	def := map[string]any{"target": target, "af": 4, "type": "ping", "packets": 3,
		"description": "dctrace geolocation " + target}
	return createMeasurement(def, probeSpec(probes, "WW", probeIDs), apiKey, f)
}

// CreateTraceroute startet einen ICMP-Traceroute von den angegebenen Sonden.
func CreateTraceroute(target, apiKey string, f Fetcher, probeIDs []int) (int, error) {
	def := map[string]any{"target": target, "af": 4, "type": "traceroute", "protocol": "ICMP", "paris": 16,
		"description": "dctrace facility hints " + target}
	return createMeasurement(def, probeSpec(len(probeIDs), "WW", probeIDs), apiKey, f)
}

// FetchResults holt die Ergebnisse einer Messung.
func FetchResults(id int, f Fetcher) ([]map[string]any, error) {
	var out []map[string]any
	err := f.GetJSON(fmt.Sprintf("%s/measurements/%d/results/", atlas, id), map[string]string{"format": "json"}, &out)
	return out, err
}

// NearbyProbeIDs liefert aktive Atlas-Sonden im Umkreis.
func NearbyProbeIDs(lat, lon, radiusKm float64, f Fetcher, limit int) ([]int, error) {
	var resp struct {
		Results []struct {
			ID int `json:"id"`
		} `json:"results"`
	}
	params := map[string]string{
		"radius":    fmt.Sprintf("%g,%g:%d", lat, lon, int(max64(radiusKm, 1))),
		"status":    "1",
		"page_size": strconv.Itoa(limit),
	}
	if err := f.GetJSON(atlas+"/probes/", params, &resp); err != nil {
		return nil, err
	}
	var ids []int
	for i, r := range resp.Results {
		if i >= limit {
			break
		}
		ids = append(ids, r.ID)
	}
	return ids, nil
}

// ProbeLocations holt die Koordinaten der Sonden.
func ProbeLocations(ids []int, f Fetcher) map[int][2]float64 {
	out := map[int][2]float64{}
	for i := 0; i < len(ids); i += 100 {
		end := i + 100
		if end > len(ids) {
			end = len(ids)
		}
		var strs []string
		for _, id := range ids[i:end] {
			strs = append(strs, strconv.Itoa(id))
		}
		var resp struct {
			Results []struct {
				ID       int `json:"id"`
				Geometry struct {
					Coordinates []float64 `json:"coordinates"`
				} `json:"geometry"`
			} `json:"results"`
		}
		if err := f.GetJSON(atlas+"/probes/", map[string]string{"id__in": strings.Join(strs, ","), "page_size": "100"}, &resp); err != nil {
			continue
		}
		for _, p := range resp.Results {
			if len(p.Geometry.Coordinates) == 2 {
				out[p.ID] = [2]float64{p.Geometry.Coordinates[1], p.Geometry.Coordinates[0]}
			}
		}
	}
	return out
}

// ResultsToMeasurements wandelt Ping-Ergebnisse in Messungen (beste RTT je Sonde).
func ResultsToMeasurements(results []map[string]any, f Fetcher) []Measurement {
	best := map[int]float64{}
	for _, r := range results {
		minv, ok := r["min"].(float64)
		if !ok || minv <= 0 {
			continue
		}
		pid := int(toFloat(r["prb_id"]))
		if cur, seen := best[pid]; !seen || minv < cur {
			best[pid] = minv
		}
	}
	var ids []int
	for pid := range best {
		ids = append(ids, pid)
	}
	sort.Ints(ids)
	locs := ProbeLocations(ids, f)
	var ms []Measurement
	for _, pid := range ids {
		if loc, ok := locs[pid]; ok {
			ms = append(ms, Measurement{ProbeID: strconv.Itoa(pid), Lat: loc[0], Lon: loc[1], RTTms: best[pid]})
		}
	}
	return ms
}

// TracerouteHops liefert pro Sonde die antwortenden Router-IPs in Reihenfolge.
func TracerouteHops(results []map[string]any) [][]string {
	var paths [][]string
	for _, r := range results {
		var hops []string
		seen := map[string]bool{}
		hopList, _ := r["result"].([]any)
		for _, h := range hopList {
			hop, _ := h.(map[string]any)
			replies, _ := hop["result"].([]any)
			for _, rp := range replies {
				reply, _ := rp.(map[string]any)
				if ip, ok := reply["from"].(string); ok && ip != "" && !seen[ip] {
					seen[ip] = true
					hops = append(hops, ip)
					break
				}
			}
		}
		paths = append(paths, hops)
	}
	return paths
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	default:
		return 0
	}
}

func wait(id, expected int, f Fetcher, waitFor, poll time.Duration, sleep func(time.Duration)) []map[string]any {
	deadline := time.Now().Add(waitFor)
	var results []map[string]any
	for time.Now().Before(deadline) {
		sleep(poll)
		results, _ = FetchResults(id, f)
		if float64(len(results)) >= float64(expected)*0.8 {
			break
		}
	}
	return results
}

// MeasureWithAtlas startet eine Ping-Messung und wartet auf die Ergebnisse.
func MeasureWithAtlas(target, apiKey string, f Fetcher, probes int, probeIDs []int,
	waitFor, poll time.Duration, sleep func(time.Duration)) ([]Measurement, error) {
	id, err := CreatePing(target, apiKey, f, probes, probeIDs)
	if err != nil {
		return nil, err
	}
	expected := probes
	if len(probeIDs) > 0 {
		expected = len(probeIDs)
	}
	return ResultsToMeasurements(wait(id, expected, f, waitFor, poll, sleep), f), nil
}

// TracerouteWithAtlas startet einen Traceroute und liefert die Router-Pfade.
func TracerouteWithAtlas(target, apiKey string, f Fetcher, probeIDs []int,
	waitFor, poll time.Duration, sleep func(time.Duration)) ([][]string, error) {
	id, err := CreateTraceroute(target, apiKey, f, probeIDs)
	if err != nil {
		return nil, err
	}
	return TracerouteHops(wait(id, len(probeIDs), f, waitFor, poll, sleep)), nil
}
