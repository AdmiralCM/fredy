package dctrace

import "testing"

func TestNormalizeIndicator(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4":                       "1.2.3.4",
		"hxxp://evil[.]example/payload": "evil.example",
		"https://Evil.Example:8443/x":   "evil.example",
		"evil.example.":                 "evil.example",
		"[2001:db8::1]:443":             "2001:db8::1",
		"2001:db8::1":                   "2001:db8::1",
		"c2.example:4444":               "c2.example",
	}
	for in, want := range cases {
		if got := NormalizeIndicator(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveIPPassthrough(t *testing.T) {
	got := Resolve("8.8.8.8", func(string) []string { t.Fatal("no DNS for IPs"); return nil })
	if len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("got %v", got)
	}
}

func TestResolveDomainUsesResolver(t *testing.T) {
	got := Resolve("hxxps://bad[.]example/x", func(h string) []string {
		if h == "bad.example" {
			return []string{"203.0.113.5"}
		}
		return nil
	})
	if len(got) != 1 || got[0] != "203.0.113.5" {
		t.Fatalf("got %v", got)
	}
}

func TestIsPublic(t *testing.T) {
	public := []string{"8.8.8.8", "3.121.10.20", "185.199.108.7"}
	private := []string{"10.0.0.1", "192.168.1.1", "127.0.0.1", "203.0.113.9", "100.64.0.1"}
	for _, ip := range public {
		if !IsPublic(ip) {
			t.Errorf("%s should be public", ip)
		}
	}
	for _, ip := range private {
		if IsPublic(ip) {
			t.Errorf("%s should not be public", ip)
		}
	}
}
