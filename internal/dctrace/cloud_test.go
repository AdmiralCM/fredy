package dctrace

import (
	"testing"
	"time"
)

const awsJSON = `{"prefixes":[
  {"ip_prefix":"3.0.0.0/8","region":"GLOBAL","service":"AMAZON"},
  {"ip_prefix":"3.120.0.0/14","region":"eu-central-1","service":"EC2"}],
  "ipv6_prefixes":[{"ipv6_prefix":"2a05:d014::/36","region":"eu-central-1","service":"EC2"}]}`

func mustRanges(t *testing.T, fn func([]byte) ([]CloudRange, error), data string) []CloudRange {
	t.Helper()
	r, err := fn([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLongestPrefixWins(t *testing.T) {
	m := MatchIP("3.121.1.1", mustRanges(t, parseAWS, awsJSON))
	if m == nil || m.Region != "eu-central-1" || m.Prefix != "3.120.0.0/14" {
		t.Fatalf("got %+v", m)
	}
	if m.RegionLocation != "Frankfurt, DE" {
		t.Fatalf("region location %q", m.RegionLocation)
	}
}

func TestIPv6AndNoMatch(t *testing.T) {
	r := mustRanges(t, parseAWS, awsJSON)
	if m := MatchIP("2a05:d014::1", r); m == nil || m.Region != "eu-central-1" {
		t.Fatalf("ipv6 got %+v", m)
	}
	if m := MatchIP("198.51.100.1", r); m != nil {
		t.Fatalf("expected no match, got %+v", m)
	}
}

func TestOtherParsers(t *testing.T) {
	gcp := mustRanges(t, parseGCP, `{"prefixes":[{"ipv4Prefix":"34.0.0.0/15","scope":"europe-west3","service":"GC"}]}`)
	ora := mustRanges(t, parseOracle, `{"regions":[{"region":"eu-frankfurt-1","cidrs":[{"cidr":"129.159.0.0/16","tags":["OCI"]}]}]}`)
	cf := parsePlain("cloudflare", "173.245.48.0/20\n103.21.244.0/22\n")
	do := parseGeofeed("digitalocean", "# comment\n104.131.0.0/18,US,US-NY,New York,10001\n")
	if m := MatchIP("34.1.2.3", gcp); m == nil || m.Region != "europe-west3" {
		t.Fatalf("gcp %+v", m)
	}
	if m := MatchIP("129.159.1.1", ora); m == nil || m.RegionLocation != "Frankfurt, DE" {
		t.Fatalf("oracle %+v", m)
	}
	if m := MatchIP("173.245.50.1", cf); m == nil || m.Provider != "cloudflare" {
		t.Fatalf("cf %+v", m)
	}
	if m := MatchIP("104.131.1.1", do); m == nil || m.Region != "US/US-NY/New York" {
		t.Fatalf("do %+v", m)
	}
}

func cloudRoutes() map[string]any {
	return map[string]any{
		"amazonaws": awsJSON, "gstatic": `{"prefixes":[]}`, "oracle": `{"regions":[]}`,
		"cloudflare.com/ips-v4": "", "cloudflare.com/ips-v6": "", "digitalocean": "",
	}
}

func TestLoadRangesToleratesFailures(t *testing.T) {
	routes := cloudRoutes()
	routes["gstatic"] = &HTTPError{Status: 500, URL: "gcp"}
	f := newFake(routes)
	ranges, errs := LoadRanges(f, "", time.Hour)
	if len(ranges) != 3 {
		t.Fatalf("got %d ranges", len(ranges))
	}
	found := false
	for _, e := range errs {
		if contains(e, "gcp") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected gcp error, got %v", errs)
	}
}

func TestLoadRangesUsesCache(t *testing.T) {
	f := newFake(cloudRoutes())
	dir := t.TempDir()
	first, _ := LoadRanges(f, dir, time.Hour)
	n := len(f.calls)
	second, _ := LoadRanges(f, dir, time.Hour)
	if len(first) != 3 || len(second) != 3 {
		t.Fatalf("ranges %d/%d", len(first), len(second))
	}
	if len(f.calls) != n {
		t.Fatalf("second run hit network: %d extra calls", len(f.calls)-n)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && indexOf(s, sub) >= 0 }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
