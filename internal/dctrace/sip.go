package dctrace

import (
	"bufio"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
)

// SIPSource ist eine oeffentliche IP, die in SIP-Nachrichten oder PBX-Logs auftauchte.
type SIPSource struct {
	IP         string   `json:"ip"`
	Count      int      `json:"count"`
	Where      []string `json:"where"`       // z. B. "Via received", "Contact", "SDP c=", "Log"
	UserAgents []string `json:"user_agents"` // User-Agent/Server-Header derselben Nachricht
}

// SIPEvidence fasst alles zusammen, was sich passiv aus SIP-Daten ziehen laesst.
type SIPEvidence struct {
	Messages   int         `json:"messages"`
	Sources    []SIPSource `json:"sources"`
	Numbers    []string    `json:"numbers"` // angezeigte Rufnummern (From, P-Asserted-Identity, ...)
	UserAgents []string    `json:"user_agents"`
	Excluded   int         `json:"excluded"` // Treffer, die per --exclude verworfen wurden
}

var (
	sipStartLine = regexp.MustCompile(`(?:^|\s)(?:[A-Z]+ sips?:\S+ SIP/2\.0$|SIP/2\.0 \d{3}\b)`)
	sipHeader    = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.*)$`)
	sipURIHost   = regexp.MustCompile(`sips?:(?:([^@;>\s]+)@)?(\[[0-9a-fA-F:.]+\]|[^;>:\s]+)`)
	viaSentBy    = regexp.MustCompile(`SIP/2\.0/[A-Za-z]+\s+(\[[0-9a-fA-F:.]+\]|[^;:\s]+)`)
	viaReceived  = regexp.MustCompile(`;\s*received=(\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+)`)
	sdpConn      = regexp.MustCompile(`^[co]=.*\bIP[46]\s+([0-9a-fA-F:.]+)`)
	phoneNumber  = regexp.MustCompile(`^\+?[0-9]{6,15}$`)
	logToken     = regexp.MustCompile(`[0-9a-fA-F:.]{7,}`)
)

// Kompakte SIP-Headernamen (RFC 3261, 7.3.3).
var sipCompact = map[string]string{"v": "via", "m": "contact", "f": "from", "t": "to"}

type sipCollector struct {
	exclude  []*net.IPNet
	byIP     map[string]*SIPSource
	order    []string
	numbers  map[string]bool
	uas      map[string]bool
	msgIPs   []string
	msgUA    string
	ev       SIPEvidence
	inSIPMsg bool
}

// ParseSIP liest rohe SIP-Nachrichten (z. B. aus sngrep, Wireshark "Follow UDP",
// Asterisk "sip set debug on") und/oder PBX-Logzeilen (Asterisk-Security-Log,
// fail2ban, FreeSWITCH, Kamailio) und sammelt die oeffentlichen Absender-IPs.
// Es wird nichts gesendet; exclude filtert z. B. die Server des eigenen Telefonanbieters.
func ParseSIP(r io.Reader, exclude []*net.IPNet) SIPEvidence {
	c := &sipCollector{exclude: exclude, byIP: map[string]*SIPSource{},
		numbers: map[string]bool{}, uas: map[string]bool{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		c.line(strings.TrimRight(sc.Text(), "\r"))
	}
	c.endMessage()

	for _, ip := range c.order {
		c.ev.Sources = append(c.ev.Sources, *c.byIP[ip])
	}
	sort.SliceStable(c.ev.Sources, func(i, j int) bool { return c.ev.Sources[i].Count > c.ev.Sources[j].Count })
	c.ev.Numbers = sortedKeys(c.numbers)
	c.ev.UserAgents = sortedKeys(c.uas)
	return c.ev
}

func (c *sipCollector) line(l string) {
	trimmed := strings.TrimSpace(l)
	// Startzeile; darf auch hinter einem Log-Zeitstempel stehen.
	if sipStartLine.MatchString(trimmed) {
		c.endMessage()
		c.inSIPMsg = true
		c.ev.Messages++
		return
	}
	if c.inSIPMsg {
		if trimmed == "" {
			return // Leerzeile trennt Header und SDP-Body
		}
		if m := sdpConn.FindStringSubmatch(trimmed); m != nil {
			c.add(m[1], "SDP "+trimmed[:2])
			return
		}
		if m := sipHeader.FindStringSubmatch(trimmed); m != nil {
			c.header(strings.ToLower(m[1]), m[2])
			return
		}
		if len(trimmed) > 1 && trimmed[1] == '=' {
			return // sonstige SDP-Zeile
		}
		c.endMessage()
	}
	// Freitext-Logzeile: alle IP-Literale einsammeln.
	for _, tok := range logToken.FindAllString(l, -1) {
		c.add(stripPort(tok), "Log")
	}
}

func (c *sipCollector) header(name, value string) {
	if long, ok := sipCompact[name]; ok {
		name = long
	}
	switch name {
	case "via":
		if m := viaReceived.FindStringSubmatch(value); m != nil {
			c.add(m[1], "Via received")
		} else if m := viaSentBy.FindStringSubmatch(value); m != nil {
			c.add(m[1], "Via")
		}
	case "contact", "from", "to", "p-asserted-identity", "remote-party-id", "p-preferred-identity", "record-route":
		for _, m := range sipURIHost.FindAllStringSubmatch(value, -1) {
			c.add(m[2], headerLabel(name))
			if name != "to" && name != "record-route" && phoneNumber.MatchString(m[1]) {
				c.numbers[m[1]] = true
			}
		}
	case "user-agent", "server":
		c.msgUA = strings.TrimSpace(value)
		if c.msgUA != "" {
			c.uas[c.msgUA] = true
		}
	case "x-real-ip", "x-forwarded-for":
		for _, p := range strings.Split(value, ",") {
			c.add(strings.TrimSpace(p), headerLabel(name))
		}
	}
}

func headerLabel(name string) string {
	parts := strings.Split(name, "-")
	for i, p := range parts {
		if p == "ip" {
			parts[i] = "IP"
		} else if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

func (c *sipCollector) endMessage() {
	if c.msgUA != "" {
		for _, ip := range c.msgIPs {
			s := c.byIP[ip]
			if !containsStr(s.UserAgents, c.msgUA) {
				s.UserAgents = append(s.UserAgents, c.msgUA)
			}
		}
	}
	c.msgIPs, c.msgUA, c.inSIPMsg = nil, "", false
}

func (c *sipCollector) add(raw, where string) {
	ip := strings.Trim(raw, "[]")
	parsed := net.ParseIP(ip)
	if parsed == nil || !IsPublic(ip) {
		return
	}
	ip = parsed.String()
	for _, n := range c.exclude {
		if n.Contains(parsed) {
			c.ev.Excluded++
			return
		}
	}
	s, ok := c.byIP[ip]
	if !ok {
		s = &SIPSource{IP: ip}
		c.byIP[ip] = s
		c.order = append(c.order, ip)
	}
	s.Count++
	if !containsStr(s.Where, where) {
		s.Where = append(s.Where, where)
	}
	if c.inSIPMsg && !containsStr(c.msgIPs, ip) {
		c.msgIPs = append(c.msgIPs, ip)
	}
}

// stripPort macht aus "1.2.3.4:5060" bzw. "1.2.3.4.5060" (fail2ban) eine IP.
func stripPort(tok string) string {
	tok = strings.Trim(tok, ".:")
	if net.ParseIP(tok) != nil {
		return tok
	}
	if strings.Count(tok, ":") == 1 && strings.Contains(tok, ".") {
		return tok[:strings.Index(tok, ":")]
	}
	if parts := strings.Split(tok, "."); len(parts) == 5 {
		return strings.Join(parts[:4], ".")
	}
	return tok
}

// ParseCIDRList liest eine kommagetrennte Liste von Netzen oder Einzel-IPs.
func ParseCIDRList(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if ip := net.ParseIP(p); ip != nil && ip.To4() != nil {
				p += "/32"
			} else {
				p += "/128"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
