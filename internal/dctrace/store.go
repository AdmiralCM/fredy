package dctrace

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SaveJSON legt den Bericht als JSON-Datei ab und liefert den Pfad.
func SaveJSON(r *Report, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	safe := strings.NewReplacer(":", "_", "/", "_").Replace(r.Host)
	ts := strings.NewReplacer(":", "", "-", "").Replace(r.CreatedAt)
	if len(ts) > 15 {
		ts = ts[:15]
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s.json", safe, ts))
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return path, os.WriteFile(path, b, 0o644)
}

// SaveSupabase schreibt die IP-Zeilen in die Tabelle investigations (PostgREST).
func SaveSupabase(r *Report, url, key string) error {
	if url == "" {
		url = os.Getenv("SUPABASE_URL")
	}
	if key == "" {
		key = os.Getenv("SUPABASE_KEY")
	}
	if url == "" || key == "" {
		return fmt.Errorf("SUPABASE_URL/SUPABASE_KEY fehlen")
	}
	var rows []map[string]any
	for _, ip := range r.IPs {
		row := map[string]any{
			"indicator": r.Indicator, "host": r.Host, "ip": ip.IP,
			"verdict": ip.Verdict, "confidence": ip.Confidence, "report": ip,
		}
		if ip.Info.ASN != 0 {
			row["asn"] = ip.Info.ASN
			row["as_name"] = ip.Info.ASName
		}
		if ip.Cloud != nil {
			row["cloud_provider"] = ip.Cloud.Provider
			row["cloud_region"] = ip.Cloud.Region
		}
		if ip.Geo != nil {
			row["lat"], row["lon"], row["radius_km"] = ip.Geo.Lat, ip.Geo.Lon, ip.Geo.RadiusKm
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	headers := map[string]string{"apikey": key, "Authorization": "Bearer " + key, "Prefer": "return=minimal"}
	return NewHTTPFetcher().PostJSON(strings.TrimRight(url, "/")+"/rest/v1/investigations", rows, headers, nil)
}
