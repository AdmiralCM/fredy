package dctrace

import (
	"net"
	"net/url"
	"strings"
)

// Resolver loest einen Hostnamen zu IP-Strings auf (fuer Tests ersetzbar).
type Resolver func(host string) []string

// NormalizeIndicator akzeptiert IP, Domain oder URL (auch entschaerft wie
// hxxp://evil[.]com) und liefert den Host.
func NormalizeIndicator(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "[.]", ".")
	s = strings.ReplaceAll(s, "(.)", ".")
	s = strings.ReplaceAll(s, "hxxp", "http")
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	s = strings.Split(s, "/")[0]
	if strings.HasPrefix(s, "[") && strings.Contains(s, "]") {
		s = s[1:strings.Index(s, "]")]
	} else if strings.Count(s, ":") == 1 {
		s = strings.Split(s, ":")[0]
	}
	return strings.TrimRight(s, ".")
}

// IsIP sagt, ob value eine IP-Adresse ist.
func IsIP(value string) bool { return net.ParseIP(value) != nil }

// SystemResolver nutzt den normalen DNS-Resolver des Systems.
func SystemResolver(host string) []string {
	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil
	}
	return addrs
}

// Resolve normalisiert den Indikator und loest Domains auf.
func Resolve(indicator string, resolver Resolver) []string {
	host := NormalizeIndicator(indicator)
	if IsIP(host) {
		return []string{host}
	}
	return resolver(host)
}

// IsPublic sagt, ob die IP global routbar ist (nicht privat/reserviert).
func IsPublic(ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	// 100.64.0.0/10 (CGNAT) und 192.0.2.0/24 etc. gelten ebenfalls als nicht oeffentlich.
	for _, cidr := range nonPublicCIDRs {
		if cidr.Contains(addr) {
			return false
		}
	}
	return true
}

var nonPublicCIDRs = func() []*net.IPNet {
	blocks := []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "100::/64", "2001:db8::/32",
	}
	var out []*net.IPNet
	for _, b := range blocks {
		if _, n, err := net.ParseCIDR(b); err == nil {
			out = append(out, n)
		}
	}
	return out
}()
