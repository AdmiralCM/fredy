package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	dc "github.com/AdmiralCM/fredy/internal/dctrace"
)

// parse erlaubt Flags vor und nach den Positionsargumenten ("dctrace abuse fall --send").
// Das Standardpaket hoert sonst beim ersten Positionsargument auf und ignoriert den Rest.
func parse(fs *flag.FlagSet, args []string) {
	var pos []string
	for {
		_ = fs.Parse(args)
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			pos = append(pos, rest...)
			break
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
	_ = fs.Parse(append([]string{"--"}, pos...))
}

func openOptionalCase(dir string) (*dc.Case, error) {
	if dir == "" {
		return nil, nil
	}
	return dc.OpenCase(dir)
}

func addToCase(c *dc.Case, r *dc.Report) error {
	e, err := c.AddInvestigation(r, actorName())
	if err == nil {
		fmt.Fprintf(os.Stderr, "In Fallakte aufgenommen: %s (SHA-256 %s)\n", e.File, e.SHA256)
	}
	return err
}

// actorName ist die handelnde Person; leer bedeutet: wer den Fall angelegt hat.
func actorName() string { return os.Getenv("DCTRACE_EXAMINER") }

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "Fehler:", err)
	return 1
}

func cmdCase(args []string) int {
	const usage = "Aufruf: dctrace case <new|auth|add|verify|report> <ordner> [flags]"
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("case "+sub, flag.ExitOnError)
	var title, ref, examiner string
	var a dc.Authorization
	switch sub {
	case "new":
		fs.StringVar(&title, "title", "", "Titel des Falls (Pflicht)")
		fs.StringVar(&ref, "ref", "", "eigenes oder behoerdliches Aktenzeichen")
		fs.StringVar(&examiner, "examiner", actorName(), "bearbeitende Person (Pflicht, sonst DCTRACE_EXAMINER)")
	case "auth":
		fs.StringVar(&a.Type, "type", "", "eigentum, einwilligung oder richterlich")
		fs.StringVar(&a.System, "system", "", "Hostname des Systems")
		fs.StringVar(&a.GrantedBy, "by", "", "Eigentuemer, Betreiber oder Gericht")
		fs.StringVar(&a.Reference, "ref", "", "Aktenzeichen des Beschlusses")
		fs.StringVar(&a.Date, "date", "", "Datum JJJJ-MM-TT")
		fs.StringVar(&a.ValidUntil, "valid-until", "", "gueltig bis einschliesslich JJJJ-MM-TT")
		fs.StringVar(&a.Scope, "scope", "", "Umfang: was ausgewertet werden darf")
		fs.StringVar(&a.Document, "doc", "", "Beschluss oder Freigabe als Datei")
	case "add", "verify", "report":
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	parse(fs, args[1:])
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	dir := fs.Arg(0)

	if sub == "new" {
		c, err := dc.CreateCase(dir, title, ref, examiner)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Fallakte angelegt: %s\nPruefsumme: %s\n", dir, c.HeadHash())
		return 0
	}
	c, err := dc.OpenCase(dir)
	if err != nil {
		return fail(err)
	}
	switch sub {
	case "auth":
		if err := c.Authorize(a, actorName()); err != nil {
			return fail(err)
		}
		fmt.Printf("Autorisierung fuer %s aufgenommen\n", a.System)
	case "add":
		if fs.NArg() < 2 {
			fmt.Fprintln(os.Stderr, "Aufruf: dctrace case add <ordner> <datei>...")
			return 2
		}
		for _, p := range fs.Args()[1:] {
			e, err := c.AddFile(dc.KindFile, p, actorName(), nil)
			if err != nil {
				return fail(err)
			}
			fmt.Printf("%s  %s\n", e.SHA256, e.File)
		}
	case "verify":
		if p := c.Verify(); len(p) > 0 {
			return fail(fmt.Errorf("akte ist nicht unversehrt:\n  %s", strings.Join(p, "\n  ")))
		}
		fmt.Printf("Akte unversehrt, %d Eintraege\n", len(c.Entries))
	case "report":
		p, err := c.WriteAuthorityReport(actorName())
		if err != nil {
			return fail(err)
		}
		fmt.Println("Report:", p, "(im Browser oeffnen, als PDF druckbar)")
	}
	fmt.Println("Pruefsumme der Beweiskette:", c.HeadHash())
	fmt.Println("Bitte getrennt von der Akte notieren, damit spaetere Aenderungen nachweisbar sind.")
	return 0
}

func cmdAbuse(args []string) int {
	fs := flag.NewFlagSet("abuse", flag.ExitOnError)
	var o dc.AbuseOptions
	fs.StringVar(&o.From, "from", os.Getenv("DCTRACE_FROM"), "Absender (sonst DCTRACE_FROM)")
	fs.StringVar(&o.Observed, "observed", "", "was wurde wann beobachtet (Pflicht fuer --send)")
	logFile := fs.String("log", "", "Datei mit belegenden Logzeilen, wird in die Mail kopiert")
	fs.StringVar(&o.Lang, "lang", "en", "Sprache der Meldung: en oder de")
	only := fs.String("ip", "", "nur diese IPs melden (kommagetrennt)")
	send := fs.Bool("send", false, "nach Rueckfrage per SMTP verschicken (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS)")
	yes := fs.Bool("yes", false, "mit --send: ohne Rueckfrage verschicken")
	coordinated := fs.Bool("coordinated", false, "Versand ist mit der ermittelnden Behoerde abgestimmt")
	again := fs.Bool("again", false, "schon gemeldete IPs erneut melden")
	parse(fs, args)
	if fs.NArg() != 1 || (o.Lang != "en" && o.Lang != "de") {
		fmt.Fprintln(os.Stderr, "Aufruf: dctrace abuse <ordner> [flags]")
		fs.PrintDefaults()
		return 2
	}
	c, err := dc.OpenCase(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	if *logFile != "" {
		fh, err := os.Open(*logFile)
		if err != nil {
			return fail(err)
		}
		b, err := io.ReadAll(io.LimitReader(fh, 64<<10+1))
		fh.Close()
		if err != nil {
			return fail(err)
		}
		if len(b) > 64<<10 {
			return fail(fmt.Errorf("%s ist groesser als 64 KB, bitte nur die belegenden Zeilen angeben", *logFile))
		}
		o.LogExcerpt = strings.ToValidUTF8(string(b), "?")
	}
	if *only != "" {
		o.OnlyIPs = map[string]bool{}
		for _, ip := range strings.Split(*only, ",") {
			o.OnlyIPs[strings.TrimSpace(ip)] = true
		}
	}
	reports, err := c.Investigations()
	if err != nil {
		return fail(err)
	}
	mails, skipped := dc.BuildAbuseMails(reports, o)
	for _, ip := range skipped {
		fmt.Fprintf(os.Stderr, "Kein Abuse-Kontakt fuer %s bekannt, bitte Kontaktformular des Hosters nutzen\n", ip)
	}
	if len(mails) == 0 {
		return fail(fmt.Errorf("nichts zu melden (zuerst: dctrace investigate <IP> --case %s)", fs.Arg(0)))
	}
	if !*send {
		return writeDrafts(c, mails, o.From)
	}

	if err := c.CheckAbuseSend(mails, o, *coordinated, *again); err != nil {
		return fail(err)
	}
	smtpConf, err := dc.SMTPFromEnv()
	if err != nil {
		return fail(err)
	}
	in := bufio.NewReader(os.Stdin)
	code := 0
	for _, m := range mails {
		fmt.Printf("\nAn: %s\nVon: %s\nBetreff: %s\n\n%s\n", m.To, o.From, m.Subject, m.Body)
		if !*yes {
			fmt.Printf("Diese Meldung an %s verschicken? Zum Bestaetigen \"senden\" eingeben: ", m.To)
			answer, _ := in.ReadString('\n')
			if strings.TrimSpace(answer) != "senden" {
				fmt.Println("Uebersprungen.")
				continue
			}
		}
		if err := c.SendAbuse(m, o.From, actorName(), smtpConf.Send); err != nil {
			code = fail(fmt.Errorf("%s: %w", m.To, err))
			continue
		}
		fmt.Println("Verschickt an", m.To)
	}
	return code
}

func writeDrafts(c *dc.Case, mails []dc.AbuseMail, from string) int {
	dir := filepath.Join(c.Dir, "entwuerfe")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	for _, m := range mails {
		eml, err := m.EML(from, time.Now(), true)
		if err != nil {
			return fail(err)
		}
		p := filepath.Join(dir, strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(m.To)+".eml")
		if err := os.WriteFile(p, eml, 0o600); err != nil {
			return fail(err)
		}
		fmt.Printf("\nAn: %s\nBetreff: %s\n\n%s\nEntwurf: %s\n", m.To, m.Subject, m.Body, p)
	}
	fmt.Println("\nNichts verschickt. Entwurf im Mailprogramm oeffnen oder mit --send versenden.")
	return 0
}

func cmdForensics(args []string) int {
	fs := flag.NewFlagSet("forensics", flag.ExitOnError)
	root := fs.String("root", "/", "Wurzel des Systems: / oder ein (nur lesend) eingehaengtes Abbild")
	system := fs.String("system", "", "Hostname, falls er im Abbild fehlt")
	logs := fs.String("log", "", "weitere Logdateien innerhalb der Wurzel (kommagetrennt, * erlaubt)")
	parse(fs, args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "Aufruf: dctrace forensics <ordner> [flags]")
		fs.PrintDefaults()
		return 2
	}
	c, err := dc.OpenCase(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	name, err := dc.SystemName(*root)
	switch {
	case name != "" && *system != "" && !strings.EqualFold(name, *system):
		return fail(fmt.Errorf("das System heisst %q, nicht %q", name, *system))
	case name == "" && *system == "":
		return fail(fmt.Errorf("hostname nicht bestimmbar (%v), bitte --system angeben", err))
	case name == "":
		name = *system
	}
	var extra []string
	if *logs != "" {
		extra = strings.Split(*logs, ",")
	}
	rep, err := dc.RunForensics(c, *root, name, extra, actorName())
	if err != nil {
		return fail(err)
	}
	e, err := c.AddForensics(rep, actorName())
	if err != nil {
		return fail(err)
	}
	fmt.Printf("System %s: %d Dateien gelesen, %d Funde\n", rep.System, len(rep.Files), len(rep.Findings))
	for _, f := range rep.Findings {
		loc := f.Path
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
		}
		fmt.Printf("  [%s] %-15s %s  %s\n", f.Severity, f.Category, f.Detail, loc)
	}
	if len(rep.RemoteIPs) > 0 {
		fmt.Println("Haeufigste oeffentliche Gegenstellen:")
		for i, ip := range rep.RemoteIPs {
			if i == 10 {
				break
			}
			fmt.Printf("  %-39s %5dx  %s\n", ip.IP, ip.Count, strings.Join(ip.Where, ", "))
		}
		fmt.Printf("Zurueckverfolgen: dctrace investigate <IP> --case %s\n", fs.Arg(0))
	}
	for _, e := range rep.Errors {
		fmt.Println("  !", e)
	}
	fmt.Printf("In Fallakte aufgenommen: %s\n", e.File)
	return 0
}
