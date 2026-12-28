package dctrace

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"sort"
	"strings"
	"time"
)

// AbuseOptions beschreibt den Vorfall aus Sicht des Meldenden.
type AbuseOptions struct {
	From       string          // Absender, z. B. "Marcel <m@example.org>"
	Observed   string          // was wurde beobachtet (Pflicht fuer den Versand)
	LogExcerpt string          // belegende Logzeilen
	Lang       string          // "en" (Standard) oder "de"
	OnlyIPs    map[string]bool // leer: alle
}

// AbuseMail ist eine fertige Meldung an genau einen Abuse-Kontakt.
type AbuseMail struct {
	To      string
	IPs     []string
	Subject string
	Body    string
}

const abusePlaceholder = "[BITTE ERGAENZEN / PLEASE COMPLETE]"

// BuildAbuseMails buendelt die Analysen eines Falls zu einer Meldung pro Abuse-Kontakt.
// skipped nennt IPs ohne verwertbaren Kontakt.
func BuildAbuseMails(reports []*Report, o AbuseOptions) (mails []AbuseMail, skipped []string) {
	type target struct {
		rep *Report
		ip  IPReport
	}
	latest := map[string]target{} // juengste Analyse je IP gewinnt
	for _, r := range reports {
		for _, ip := range r.IPs {
			if IsPublic(ip.IP) && (len(o.OnlyIPs) == 0 || o.OnlyIPs[ip.IP]) {
				latest[ip.IP] = target{r, ip}
			}
		}
	}
	byContact := map[string][]target{}
	for _, ip := range sortedMapKeys(latest) {
		t := latest[ip]
		addr := ""
		if t.ip.Info != nil {
			// RDAP ist fremde Eingabe: nur eine einzelne, gueltige Adresse zulassen.
			if a, err := mail.ParseAddress(t.ip.Info.AbuseEmail); err == nil {
				addr = strings.ToLower(a.Address)
			}
		}
		if addr == "" {
			skipped = append(skipped, ip)
			continue
		}
		byContact[addr] = append(byContact[addr], t)
	}

	de := o.Lang == "de"
	pick := func(en, german string) string {
		if de {
			return german
		}
		return en
	}
	for _, addr := range sortedMapKeys(byContact) {
		m := AbuseMail{To: addr}
		var b strings.Builder
		b.WriteString(pick("Dear abuse team,\n\nI am reporting malicious activity from infrastructure in your network.\n\n",
			"Sehr geehrtes Abuse-Team,\n\nich melde schaedliche Aktivitaet von Infrastruktur in Ihrem Netz.\n\n"))
		b.WriteString(pick("Affected systems:\n", "Betroffene Systeme:\n"))
		for _, t := range byContact[addr] {
			m.IPs = append(m.IPs, t.ip.IP)
			fmt.Fprintf(&b, "  - IP %s", t.ip.IP)
			if t.rep.Host != t.ip.IP {
				fmt.Fprintf(&b, ", Host %s", defang(t.rep.Host))
			}
			if t.ip.Info.ASN != 0 {
				fmt.Fprintf(&b, ", AS%d", t.ip.Info.ASN)
			}
			if t.ip.Info.Prefix != "" {
				fmt.Fprintf(&b, ", %s", t.ip.Info.Prefix)
			}
			fmt.Fprintf(&b, "\n    %s %s\n", pick("network ownership looked up at", "Netzzuordnung abgefragt am"), t.rep.CreatedAt)
		}
		b.WriteString(pick("\nWhat I observed:\n", "\nBeobachtung:\n"))
		b.WriteString(firstNonEmpty(strings.TrimSpace(o.Observed), abusePlaceholder) + "\n")
		if o.LogExcerpt != "" {
			b.WriteString(pick("\nLog excerpt:\n", "\nLogauszug:\n"))
			for _, l := range strings.Split(strings.TrimRight(o.LogExcerpt, "\n"), "\n") {
				b.WriteString("  " + strings.TrimRight(l, "\r") + "\n")
			}
		}
		b.WriteString(pick("\nPlease investigate, stop the abuse, and preserve the relevant logs and customer\n"+
			"records in case law enforcement requests them. I am not asking for customer data.\n"+
			"The IP was attributed to your network using public registry data only.\n\nKind regards\n",
			"\nBitte pruefen Sie den Vorfall, unterbinden Sie den Missbrauch und sichern Sie die\n"+
				"zugehoerigen Logs und Bestandsdaten fuer eine moegliche Anfrage der Strafverfolgung.\n"+
				"Ich bitte nicht um Herausgabe von Kundendaten. Die Zuordnung zu Ihrem Netz beruht\n"+
				"nur auf oeffentlichen Registry-Daten.\n\nMit freundlichen Gruessen\n"))
		if a, err := mail.ParseAddress(o.From); err == nil {
			b.WriteString(firstNonEmpty(a.Name, a.Address) + "\n")
		} else {
			b.WriteString(abusePlaceholder + "\n")
		}
		m.Body = b.String()
		m.Subject = pick("Abuse report: malicious activity from ", "Abuse-Meldung: schaedliche Aktivitaet von ") + m.IPs[0]
		if n := len(m.IPs) - 1; n > 0 {
			m.Subject += fmt.Sprintf(" (+%d)", n)
		}
		mails = append(mails, m)
	}
	sort.Strings(skipped)
	return mails, skipped
}

// defang entschaerft Hostnamen, damit Spamfilter die Meldung nicht verwerfen.
func defang(host string) string {
	if IsIP(host) {
		return host
	}
	return strings.ReplaceAll(host, ".", "[.]")
}

// EML baut die Meldung als vollstaendige E-Mail. Entwuerfe lassen sich im Mailprogramm oeffnen.
func (m AbuseMail) EML(from string, now time.Time, draft bool) ([]byte, error) {
	to, err := mail.ParseAddress(m.To)
	if err != nil {
		return nil, fmt.Errorf("empfaenger: %w", err)
	}
	var b bytes.Buffer
	h := func(k, v string) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, strings.NewReplacer("\r", " ", "\n", " ").Replace(v))
	}
	if from != "" || !draft {
		a, err := mail.ParseAddress(from)
		if err != nil {
			return nil, fmt.Errorf("absender: %w", err)
		}
		h("From", a.String())
		if !draft {
			id := make([]byte, 16)
			if _, err := rand.Read(id); err != nil {
				return nil, err
			}
			h("Message-ID", "<"+hex.EncodeToString(id)+a.Address[strings.LastIndex(a.Address, "@"):]+">")
		}
	}
	h("To", to.String())
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", now.Format(time.RFC1123Z))
	if draft {
		h("X-Unsent", "1")
	}
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(m.Body, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	return b.Bytes(), qp.Close()
}

// SMTPConfig kommt aus der Umgebung, damit das Passwort nie in der Shell-History landet.
type SMTPConfig struct{ Host, Port, User, Pass string }

// SMTPFromEnv liest SMTP_HOST, SMTP_PORT (Standard 587), SMTP_USER und SMTP_PASS.
func SMTPFromEnv() (SMTPConfig, error) {
	c := SMTPConfig{os.Getenv("SMTP_HOST"), firstNonEmpty(os.Getenv("SMTP_PORT"), "587"),
		os.Getenv("SMTP_USER"), os.Getenv("SMTP_PASS")}
	if c.Host == "" {
		return c, errors.New("SMTP_HOST ist nicht gesetzt")
	}
	return c, nil
}

// Send verschickt eine fertige E-Mail. Ohne TLS wird nur an localhost gesendet.
func (c SMTPConfig) Send(from, to string, msg []byte) error {
	sender, err := mail.ParseAddress(from)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(c.Host, c.Port)
	dialer := &net.Dialer{Timeout: 20 * time.Second}
	tlsConf := &tls.Config{ServerName: c.Host}
	var conn net.Conn
	if c.Port == "465" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsConf)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.Port != "465" {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(tlsConf); err != nil {
				return err
			}
		} else if ip := net.ParseIP(c.Host); c.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("mailserver bietet kein TLS an, Versand abgebrochen")
		}
	}
	if c.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.User, c.Pass, c.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(sender.Address); err != nil {
		return err
	}
	if err := cl.Rcpt(to); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = cl.Quit() // Die Mail ist angenommen, ein Fehler beim Abmelden aendert daran nichts.
	return nil
}

// CheckAbuseSend prueft alles, was vor einem echten Versand erfuellt sein muss.
// coordinated bestaetigt, dass die Meldung mit der ermittelnden Behoerde abgestimmt ist.
func (c *Case) CheckAbuseSend(mails []AbuseMail, o AbuseOptions, coordinated, again bool) error {
	if _, err := mail.ParseAddress(o.From); err != nil {
		return errors.New("gueltiger Absender fehlt (--from)")
	}
	if strings.TrimSpace(o.Observed) == "" {
		return errors.New("--observed fehlt: ohne Beschreibung des Vorfalls wird nichts verschickt")
	}
	if c.HasCourtOrder() && !coordinated {
		return errors.New("der Fall beruht auf einer richterlichen Anordnung. Hoster leiten Abuse-Meldungen oft an ihren " +
			"Kunden weiter, das kann Ermittlungen gefaehrden. Erst mit der Behoerde abstimmen, dann --coordinated setzen")
	}
	if again {
		return nil
	}
	for _, m := range mails {
		for _, e := range c.Entries {
			if e.Action != ActionAbuse || e.Data["empfaenger"] != m.To || e.Data["status"] == abuseFailed {
				continue
			}
			for _, ip := range m.IPs {
				if containsStr(strings.Split(e.Data["ips"], ","), ip) {
					return fmt.Errorf("%s wurde am %s schon an %s gemeldet (--again fuer erneuten Versand)", ip, e.Time, m.To)
				}
			}
		}
	}
	return nil
}

const (
	abuseSent   = "versendet"
	abuseFailed = "fehlgeschlagen"
)

// SendAbuse legt die exakte Mail als Beweismittel ab, verschickt sie und vermerkt das Ergebnis.
func (c *Case) SendAbuse(m AbuseMail, from, actor string, send func(from, to string, msg []byte) error) error {
	eml, err := m.EML(from, c.now(), false)
	if err != nil {
		return err
	}
	e, err := c.AddEvidence(KindAbuse, "abuse-"+m.To+".eml", bytes.NewReader(eml), actor, nil)
	if err != nil {
		return err
	}
	data := map[string]string{"empfaenger": m.To, "ips": strings.Join(m.IPs, ","), "mail": e.File, "status": abuseSent}
	sendErr := send(from, m.To, eml)
	if sendErr != nil {
		data["status"], data["fehler"] = abuseFailed, sendErr.Error()
	}
	return errors.Join(sendErr, c.Log(CustodyEntry{Actor: actor, Action: ActionAbuse, Data: data}))
}
