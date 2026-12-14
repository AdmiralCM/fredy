package dctrace

import (
	"strings"
	"testing"
)

// Typischer Scanner-/Toll-Fraud-Versuch direkt auf eine offene PBX.
const scannerInvite = "INVITE sip:0049301234567@198.51.100.20 SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 3.121.0.10:5071;branch=z9hG4bK-1;rport;received=3.121.0.11\r\n" +
	"From: \"100\" <sip:+4930999999@3.121.0.10>;tag=abc\r\n" +
	"To: <sip:0049301234567@198.51.100.20>\r\n" +
	"Contact: <sip:100@3.121.0.10:5071>\r\n" +
	"Call-ID: 123@192.168.1.5\r\n" +
	"User-Agent: friendly-scanner\r\n" +
	"Content-Type: application/sdp\r\n" +
	"\r\n" +
	"v=0\r\n" +
	"o=- 1 1 IN IP4 3.121.0.10\r\n" +
	"c=IN IP4 3.121.0.12\r\n" +
	"m=audio 10000 RTP/AVP 0\r\n"

const asteriskLog = `[2026-12-13 10:00:01] NOTICE[1234] chan_sip.c: Registration from '"1000"<sip:1000@198.51.100.20>' failed for '3.122.0.7:5098' - Wrong password
[2026-12-13 10:00:02] SECURITY[1235] res_security_log.c: SecurityEvent="InvalidAccountID",EventTV="2026-12-13T10:00:02",Service="SIP",RemoteAddress="IPV4/UDP/3.122.0.7/5098",LocalAddress="IPV4/UDP/10.0.0.2/5060"
2026-12-13 10:00:03,123 fail2ban.actions [99]: NOTICE [asterisk] Ban 2001:4860:4860::8888
`

func TestParseSIPInvite(t *testing.T) {
	ev := ParseSIP(strings.NewReader(scannerInvite), nil)
	if ev.Messages != 1 {
		t.Fatalf("Messages=%d", ev.Messages)
	}
	got := map[string]SIPSource{}
	for _, s := range ev.Sources {
		got[s.IP] = s
	}
	if _, ok := got["3.121.0.11"]; !ok {
		t.Fatalf("Via received fehlt: %+v", ev.Sources)
	}
	if _, ok := got["3.121.0.12"]; !ok {
		t.Fatalf("SDP c= fehlt: %+v", ev.Sources)
	}
	if s := got["3.121.0.10"]; s.Count != 3 || !containsStr(s.UserAgents, "friendly-scanner") {
		t.Fatalf("Contact/From/o= falsch: %+v", s)
	}
	if _, ok := got["192.168.1.5"]; ok {
		t.Fatal("private IP darf nicht auftauchen")
	}
	if len(ev.Numbers) != 1 || ev.Numbers[0] != "+4930999999" {
		t.Fatalf("Numbers=%v", ev.Numbers)
	}
	if ev.Sources[0].IP != "3.121.0.10" {
		t.Fatalf("Sortierung nach Haeufigkeit: %+v", ev.Sources)
	}
}

func TestParseSIPLogsAndExclude(t *testing.T) {
	excl, err := ParseCIDRList("198.51.100.0/24, 2001:4860:4860::8888")
	if err != nil {
		t.Fatal(err)
	}
	ev := ParseSIP(strings.NewReader(asteriskLog), excl)
	if len(ev.Sources) != 1 || ev.Sources[0].IP != "3.122.0.7" || ev.Sources[0].Count != 2 {
		t.Fatalf("Sources=%+v", ev.Sources)
	}
	if ev.Excluded == 0 {
		t.Fatal("Exclude wurde nicht gezaehlt")
	}
	ev = ParseSIP(strings.NewReader(asteriskLog), nil)
	found := false
	for _, s := range ev.Sources {
		if s.IP == "2001:4860:4860::8888" {
			found = true
		}
	}
	if !found {
		t.Fatalf("IPv6 aus fail2ban fehlt: %+v", ev.Sources)
	}
}

func TestStripPort(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4:5060": "1.2.3.4", "1.2.3.4.": "1.2.3.4", "2001:db8::1": "2001:db8::1",
	} {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%q)=%q, will %q", in, got, want)
		}
	}
}
