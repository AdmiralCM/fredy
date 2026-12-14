package dctrace

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var cloudSources = map[string]string{
	"aws":           "https://ip-ranges.amazonaws.com/ip-ranges.json",
	"gcp":           "https://www.gstatic.com/ipranges/cloud.json",
	"oracle":        "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
	"cloudflare_v4": "https://www.cloudflare.com/ips-v4",
	"cloudflare_v6": "https://www.cloudflare.com/ips-v6",
	"digitalocean":  "https://digitalocean.com/geo/google.csv",
}

// regionCoords bildet haeufige Cloud-Regionen auf grobe Koordinaten ab.
var regionCoords = map[string][3]any{
	"us-east-1":      {39.04, -77.49, "Ashburn, US"},
	"us-east-2":      {39.96, -83.00, "Columbus, US"},
	"us-west-1":      {37.35, -121.96, "San Jose, US"},
	"us-west-2":      {45.84, -119.70, "Boardman, US"},
	"eu-central-1":   {50.11, 8.68, "Frankfurt, DE"},
	"eu-west-1":      {53.35, -6.26, "Dublin, IE"},
	"eu-west-2":      {51.51, -0.13, "London, GB"},
	"eu-west-3":      {48.86, 2.35, "Paris, FR"},
	"eu-north-1":     {59.33, 18.07, "Stockholm, SE"},
	"ap-southeast-1": {1.35, 103.82, "Singapore, SG"},
	"ap-northeast-1": {35.68, 139.69, "Tokyo, JP"},
	"ap-south-1":     {19.08, 72.88, "Mumbai, IN"},
	"sa-east-1":      {-23.55, -46.63, "Sao Paulo, BR"},
	"europe-west1":   {50.45, 3.82, "St. Ghislain, BE"},
	"europe-west3":   {50.11, 8.68, "Frankfurt, DE"},
	"europe-west4":   {53.44, 6.84, "Eemshaven, NL"},
	"us-central1":    {41.26, -95.86, "Council Bluffs, US"},
	"asia-east1":     {24.05, 120.52, "Changhua, TW"},
	"eu-frankfurt-1": {50.11, 8.68, "Frankfurt, DE"},
	"eu-amsterdam-1": {52.37, 4.90, "Amsterdam, NL"},
	"us-ashburn-1":   {39.04, -77.49, "Ashburn, US"},
}

// CloudRange ist ein publizierter IP-Bereich eines Anbieters.
type CloudRange struct {
	Provider string
	Network  *net.IPNet
	Region   string
	Service  string
}

// CloudMatch ist der Treffer fuer eine IP.
type CloudMatch struct {
	Provider       string   `json:"provider"`
	Prefix         string   `json:"prefix"`
	Region         string   `json:"region,omitempty"`
	Service        string   `json:"service,omitempty"`
	RegionLocation string   `json:"region_location,omitempty"`
	RegionLat      *float64 `json:"region_lat,omitempty"`
	RegionLon      *float64 `json:"region_lon,omitempty"`
}

func mustCIDR(provider, cidr, region, service string, out *[]CloudRange) {
	if _, n, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
		*out = append(*out, CloudRange{provider, n, region, service})
	}
}

func parseAWS(data []byte) ([]CloudRange, error) {
	var d struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Region   string `json:"region"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Region     string `json:"region"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []CloudRange
	for _, p := range d.Prefixes {
		mustCIDR("aws", p.IPPrefix, p.Region, p.Service, &out)
	}
	for _, p := range d.IPv6Prefixes {
		mustCIDR("aws", p.IPv6Prefix, p.Region, p.Service, &out)
	}
	return out, nil
}

func parseGCP(data []byte) ([]CloudRange, error) {
	var d struct {
		Prefixes []struct {
			IPv4  string `json:"ipv4Prefix"`
			IPv6  string `json:"ipv6Prefix"`
			Scope string `json:"scope"`
			Serv  string `json:"service"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []CloudRange
	for _, p := range d.Prefixes {
		cidr := p.IPv4
		if cidr == "" {
			cidr = p.IPv6
		}
		if cidr != "" {
			mustCIDR("gcp", cidr, p.Scope, p.Serv, &out)
		}
	}
	return out, nil
}

func parseOracle(data []byte) ([]CloudRange, error) {
	var d struct {
		Regions []struct {
			Region string `json:"region"`
			CIDRs  []struct {
				CIDR string   `json:"cidr"`
				Tags []string `json:"tags"`
			} `json:"cidrs"`
		} `json:"regions"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []CloudRange
	for _, r := range d.Regions {
		for _, c := range r.CIDRs {
			mustCIDR("oracle", c.CIDR, r.Region, strings.Join(c.Tags, ","), &out)
		}
	}
	return out, nil
}

func parsePlain(provider, text string) []CloudRange {
	var out []CloudRange
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			mustCIDR(provider, line, "", "", &out)
		}
	}
	return out
}

func parseGeofeed(provider, text string) []CloudRange {
	var out []CloudRange
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	rows, _ := r.ReadAll()
	for _, row := range rows {
		if len(row) == 0 || strings.HasPrefix(row[0], "#") {
			continue
		}
		var parts []string
		for i := 1; i < len(row) && i < 4; i++ {
			if row[i] != "" {
				parts = append(parts, row[i])
			}
		}
		mustCIDR(provider, row[0], strings.Join(parts, "/"), "", &out)
	}
	return out
}

// LoadRanges laedt alle Anbieterlisten (mit optionalem 24h-Cache). Fehlende
// Quellen landen in errs, die restlichen werden trotzdem geliefert.
func LoadRanges(f Fetcher, cacheDir string, ttl time.Duration) (ranges []CloudRange, errs []string) {
	get := func(key string) ([]byte, error) { return cachedGet(f, cloudSources[key], cacheDir, ttl) }
	type loader struct {
		name string
		fn   func() ([]CloudRange, error)
	}
	loaders := []loader{
		{"aws", func() ([]CloudRange, error) {
			b, e := get("aws")
			if e != nil {
				return nil, e
			}
			return parseAWS(b)
		}},
		{"gcp", func() ([]CloudRange, error) {
			b, e := get("gcp")
			if e != nil {
				return nil, e
			}
			return parseGCP(b)
		}},
		{"oracle", func() ([]CloudRange, error) {
			b, e := get("oracle")
			if e != nil {
				return nil, e
			}
			return parseOracle(b)
		}},
		{"cloudflare", func() ([]CloudRange, error) {
			v4, e := get("cloudflare_v4")
			if e != nil {
				return nil, e
			}
			v6, e := get("cloudflare_v6")
			if e != nil {
				return nil, e
			}
			return append(parsePlain("cloudflare", string(v4)), parsePlain("cloudflare", string(v6))...), nil
		}},
		{"digitalocean", func() ([]CloudRange, error) {
			b, e := get("digitalocean")
			if e != nil {
				return nil, e
			}
			return parseGeofeed("digitalocean", string(b)), nil
		}},
	}
	for _, l := range loaders {
		r, err := l.fn()
		if err != nil {
			errs = append(errs, fmt.Sprintf("cloud ranges %s: %v", l.name, err))
			continue
		}
		ranges = append(ranges, r...)
	}
	return ranges, errs
}

func cachedGet(f Fetcher, u, cacheDir string, ttl time.Duration) ([]byte, error) {
	var path string
	if cacheDir != "" {
		sum := sha256.Sum256([]byte(u))
		path = filepath.Join(cacheDir, hex.EncodeToString(sum[:])[:16])
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) < ttl {
			return os.ReadFile(path)
		}
	}
	text, err := f.GetText(u)
	if err != nil {
		return nil, err
	}
	if path != "" {
		_ = os.MkdirAll(cacheDir, 0o755)
		_ = os.WriteFile(path, []byte(text), 0o644)
	}
	return []byte(text), nil
}

// MatchIP liefert den spezifischsten passenden Bereich (laengster Prefix).
func MatchIP(ip string, ranges []CloudRange) *CloudMatch {
	addr := net.ParseIP(ip)
	if addr == nil {
		return nil
	}
	var best *CloudRange
	bestLen := -1
	for i := range ranges {
		r := &ranges[i]
		if r.Network.Contains(addr) {
			if ones, _ := r.Network.Mask.Size(); ones > bestLen {
				best, bestLen = r, ones
			}
		}
	}
	if best == nil {
		return nil
	}
	m := &CloudMatch{Provider: best.Provider, Prefix: best.Network.String(), Region: best.Region, Service: best.Service}
	if c, ok := regionCoords[best.Region]; ok {
		lat, lon := c[0].(float64), c[1].(float64)
		m.RegionLat, m.RegionLon, m.RegionLocation = &lat, &lon, c[2].(string)
	}
	return m
}

// DefaultCacheDir ist ~/.cache/dctrace bzw. $DCTRACE_CACHE.
func DefaultCacheDir() string {
	if v := os.Getenv("DCTRACE_CACHE"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".cache", "dctrace")
}
