package dctrace

import (
	"bufio"
	"errors"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"testing"
)

func abuseReport(ip, contact string) *Report {
	return &Report{Indicator: ip, Host: ip, CreatedAt: "2026-12-28T10:00:00Z",
		IPs: []IPReport{{IP: ip, Info: &IPInfo{IP: ip, ASN: 64500, AbuseEmail: contact}}}}
}

var abuseOpts = AbuseOptions{From: "Märcel <m@example.org>", Observed: "C2-Verkehr am 28.12.", LogExcerpt: "GET /gate.php", Lang: "de"}

func TestBuildAbuseGroupsByContact(t *testing.T) {
	mails, skipped := BuildAbuseMails([]*Report{
		abuseReport("3.121.10.20", "Abuse@host.example"), abuseReport("3.121.10.21", "abuse@host.example"),
		abuseReport("185.199.108.7", "x@y.example\r\nBcc: all@z.example"), abuseReport("185.199.108.8", ""),
		abuseReport("10.0.0.1", "abuse@host.example"),
	}, abuseOpts)
	if len(mails) != 1 || len(mails[0].IPs) != 2 || mails[0].To != "abuse@host.example" {
		t.Fatalf("mails %+v", mails)
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped %v", skipped)
	}
}

func TestAbuseEMLRoundTrip(t *testing.T) {
	mails, _ := BuildAbuseMails([]*Report{abuseReport("3.121.10.20", "abuse@host.example")}, abuseOpts)
	raw, err := mails[0].EML(abuseOpts.From, testNow, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	from, err := m.Header.AddressList("From")
	if err != nil || from[0].Name != "Märcel" || m.Header.Get("X-Unsent") != "" || m.Header.Get("Message-ID") == "" {
		t.Fatalf("header %v %v", m.Header, err)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	if !strings.Contains(string(body), "C2-Verkehr am 28.12.") || !strings.Contains(string(body), "GET /gate.php") {
		t.Fatalf("body %s", body)
	}
}

func TestAbuseDraftMarksMissingFacts(t *testing.T) {
	mails, _ := BuildAbuseMails([]*Report{abuseReport("3.121.10.20", "abuse@host.example")}, AbuseOptions{})
	if !strings.Contains(mails[0].Body, abusePlaceholder) {
		t.Fatal("placeholder missing")
	}
	if _, err := mails[0].EML("", testNow, true); err != nil {
		t.Fatal(err)
	}
	if err := newTestCase(t).CheckAbuseSend(mails, AbuseOptions{From: "m@example.org"}, false, false); err == nil {
		t.Fatal("would send without a description")
	}
}

func TestAbuseSendIsLoggedAndNotRepeated(t *testing.T) {
	c := newTestCase(t)
	mails, _ := BuildAbuseMails([]*Report{abuseReport("3.121.10.20", "abuse@host.example")}, abuseOpts)
	boom := errors.New("server weg")
	if err := c.SendAbuse(mails[0], abuseOpts.From, "", func(string, string, []byte) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if err := c.CheckAbuseSend(mails, abuseOpts, false, false); err != nil {
		t.Fatalf("failed attempt must not block a retry: %v", err)
	}
	var sent []byte
	if err := c.SendAbuse(mails[0], abuseOpts.From, "", func(_, to string, msg []byte) error {
		if to != "abuse@host.example" {
			t.Fatalf("to %q", to)
		}
		sent = msg
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	last := c.Entries[len(c.Entries)-2]
	if stored, err := c.readEvidence(last); err != nil || string(stored) != string(sent) {
		t.Fatalf("stored mail differs from sent mail: %v", err)
	}
	if err := c.CheckAbuseSend(mails, abuseOpts, false, false); err == nil {
		t.Fatal("would report twice")
	}
	if err := c.CheckAbuseSend(mails, abuseOpts, false, true); err != nil {
		t.Fatal(err)
	}
}

func TestCourtOrderCaseNeedsCoordination(t *testing.T) {
	c := newTestCase(t)
	if err := c.Authorize(courtOrder(t, "web01"), ""); err != nil {
		t.Fatal(err)
	}
	mails, _ := BuildAbuseMails([]*Report{abuseReport("3.121.10.20", "abuse@host.example")}, abuseOpts)
	if err := c.CheckAbuseSend(mails, abuseOpts, false, false); err == nil {
		t.Fatal("would tip off the suspect")
	}
	if err := c.CheckAbuseSend(mails, abuseOpts, true, false); err != nil {
		t.Fatal(err)
	}
}

// smtpSink nimmt eine Mail entgegen und liefert Kommandos und Inhalt.
func smtpSink(t *testing.T) (port string, got <-chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ch := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reply := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
		reply("220 test")
		var all strings.Builder
		data := false
		for sc := bufio.NewScanner(conn); sc.Scan(); {
			line := sc.Text()
			all.WriteString(line + "\n")
			switch {
			case data && line != ".":
			case line == "DATA":
				data = true
				reply("354 weiter")
			case line == "QUIT":
				reply("221 ende")
				ch <- all.String()
				return
			default:
				data = false
				reply("250 ok")
			}
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, ch
}

func TestSMTPSend(t *testing.T) {
	port, got := smtpSink(t)
	mails, _ := BuildAbuseMails([]*Report{abuseReport("3.121.10.20", "abuse@host.example")}, abuseOpts)
	c := newTestCase(t)
	if err := c.SendAbuse(mails[0], abuseOpts.From, "", SMTPConfig{Host: "127.0.0.1", Port: port}.Send); err != nil {
		t.Fatal(err)
	}
	s := <-got
	for _, want := range []string{"MAIL FROM:<m@example.org>", "RCPT TO:<abuse@host.example>", "GET /gate.php"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
}
