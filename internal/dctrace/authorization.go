package dctrace

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Rechtsgrundlagen fuer den Zugriff auf ein System.
const (
	AuthOwner   = "eigentum"     // eigener Server
	AuthConsent = "einwilligung" // schriftliche Freigabe des Betreibers
	AuthCourt   = "richterlich"  // richterliche Anordnung
)

const dateLayout = "2006-01-02"

// Authorization dokumentiert, warum ein bestimmtes System ausgewertet werden darf.
// dctrace prueft Vollstaendigkeit und Gueltigkeitszeitraum, nicht die Echtheit.
type Authorization struct {
	Type       string // AuthOwner, AuthConsent, AuthCourt
	System     string // Hostname des Systems
	GrantedBy  string // Eigentuemer, Betreiber oder Gericht
	Reference  string // Aktenzeichen des Beschlusses
	Date       string // JJJJ-MM-TT
	ValidUntil string // JJJJ-MM-TT, einschliesslich
	Scope      string // was ausgewertet werden darf
	Document   string // Pfad zum Beschluss / zur Freigabe
	Seq        int    // Nummer in der Beweiskette (nach dem Speichern)
}

func (a Authorization) validate() error {
	var missing []string
	need := func(v, flag string) {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, flag)
		}
	}
	need(a.System, "--system")
	need(a.GrantedBy, "--by")
	switch a.Type {
	case AuthOwner:
	case AuthConsent:
		need(a.Date, "--date")
		need(a.Document, "--doc")
	case AuthCourt:
		need(a.Date, "--date")
		need(a.Reference, "--ref")
		need(a.Scope, "--scope")
		need(a.ValidUntil, "--valid-until")
		need(a.Document, "--doc")
	default:
		return fmt.Errorf("unbekannte Autorisierung %q (erlaubt: %s, %s, %s)", a.Type, AuthOwner, AuthConsent, AuthCourt)
	}
	if len(missing) > 0 {
		return fmt.Errorf("fuer %q fehlen: %s", a.Type, strings.Join(missing, ", "))
	}
	for _, d := range []string{a.Date, a.ValidUntil} {
		if d == "" {
			continue
		}
		if _, err := time.Parse(dateLayout, d); err != nil {
			return fmt.Errorf("datum %q ist nicht JJJJ-MM-TT", d)
		}
	}
	if a.ValidUntil != "" && a.ValidUntil < a.Date {
		return errors.New("--valid-until liegt vor --date")
	}
	return nil
}

// Authorize nimmt eine Autorisierung samt Dokument in die Fallakte auf.
func (c *Case) Authorize(a Authorization, actor string) error {
	if err := a.validate(); err != nil {
		return err
	}
	docFile, docHash := "", ""
	if a.Document != "" {
		e, err := c.AddFile(KindAuthDoc, a.Document, actor, nil)
		if err != nil {
			return fmt.Errorf("dokument: %w", err)
		}
		docFile, docHash = e.File, e.SHA256
	}
	return c.Log(CustodyEntry{Actor: actor, Action: ActionAuth, Kind: a.Type, Data: map[string]string{
		"system": a.System, "erteilt_von": a.GrantedBy, "aktenzeichen": a.Reference, "datum": a.Date,
		"gueltig_bis": a.ValidUntil, "umfang": a.Scope, "dokument": docFile, "dokument_sha256": docHash,
	}})
}

// Authorizations liefert alle Autorisierungen des Falls.
func (c *Case) Authorizations() []Authorization {
	var out []Authorization
	for _, e := range c.Entries {
		if e.Action != ActionAuth {
			continue
		}
		d := e.Data
		out = append(out, Authorization{Type: e.Kind, System: d["system"], GrantedBy: d["erteilt_von"],
			Reference: d["aktenzeichen"], Date: d["datum"], ValidUntil: d["gueltig_bis"],
			Scope: d["umfang"], Document: d["dokument"], Seq: e.Seq})
	}
	return out
}

// HasCourtOrder sagt, ob der Fall auf einer richterlichen Anordnung beruht.
func (c *Case) HasCourtOrder() bool {
	for _, a := range c.Authorizations() {
		if a.Type == AuthCourt {
			return true
		}
	}
	return false
}

// AuthorizationFor sucht eine heute gueltige Autorisierung fuer genau dieses System.
func (c *Case) AuthorizationFor(system string) (*Authorization, error) {
	today := c.now().Format(dateLayout)
	reason := "keine Autorisierung fuer dieses System in der Fallakte"
	auths := c.Authorizations()
	for i := len(auths) - 1; i >= 0; i-- {
		a := auths[i]
		if !strings.EqualFold(a.System, system) {
			continue
		}
		if a.Date > today {
			reason = "Autorisierung gilt erst ab " + a.Date
			continue
		}
		if a.ValidUntil != "" && a.ValidUntil < today {
			reason = "Autorisierung ist am " + a.ValidUntil + " abgelaufen"
			continue
		}
		return &a, nil
	}
	return nil, fmt.Errorf("%s: %s", system, reason)
}
