package dctrace

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed authority.html
var authorityHTML string

var authorityTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"pct":  func(v float64) string { return fmt.Sprintf("%.0f %%", v*100) },
	"join": strings.Join,
	"pos": func(l *Location) string {
		if l == nil {
			return "nicht bestimmbar"
		}
		if l.Lat == nil || l.Lon == nil || l.RadiusKm == nil {
			return l.Label
		}
		return fmt.Sprintf("%s (%.4f, %.4f, ±%.0f km)", l.Label, *l.Lat, *l.Lon, *l.RadiusKm)
	},
	"source": func(l *Location) string {
		if l == nil {
			return ""
		}
		return locationSources[strings.SplitN(l.Source, ":", 2)[0]]
	},
	"authtype": func(t string) string {
		return map[string]string{AuthOwner: "Eigenes System", AuthConsent: "Einwilligung des Betreibers",
			AuthCourt: "Richterliche Anordnung"}[t]
	},
}).Parse(authorityHTML))

var locationSources = map[string]string{
	"facility":            "Rechenzentrum aus PeeringDB, eingegrenzt durch Latenz/Router-Namen",
	"facility-candidates": "mehrere moegliche Rechenzentren aus PeeringDB",
	"latency":             "Latenzmessung",
	"cloud-region":        "veröffentlichte IP-Liste des Cloud-Anbieters",
	"geoip-db":            "Geo-IP-Datenbank, nur grober Anhaltspunkt",
	"rdap-country":        "Länderangabe der Registry, nur grober Anhaltspunkt",
}

type authorityData struct {
	Case           *Case
	Created        string
	Authorizations []Authorization
	Investigations []*Report
	Forensics      []*ForensicReport
	Abuse          []CustodyEntry
	Evidence       []CustodyEntry
	Head           string
}

// WriteAuthorityReport prueft die Akte und erzeugt daraus einen druckbaren HTML-Report
// fuer Strafverfolgung oder Provider. Bei beschaedigter Akte entsteht kein Report.
func (c *Case) WriteAuthorityReport(actor string) (string, error) {
	if p := c.Verify(); len(p) > 0 {
		return "", fmt.Errorf("akte ist nicht unversehrt: %s", strings.Join(p, "; "))
	}
	now := c.now()
	d := authorityData{Case: c, Created: now.UTC().Format(time.RFC3339), Authorizations: c.Authorizations(), Head: c.HeadHash()}
	var err error
	if d.Investigations, err = c.Investigations(); err != nil {
		return "", err
	}
	if d.Forensics, err = c.Forensics(); err != nil {
		return "", err
	}
	for _, e := range c.Entries {
		switch e.Action {
		case ActionEvidence:
			d.Evidence = append(d.Evidence, e)
		case ActionAbuse:
			d.Abuse = append(d.Abuse, e)
		}
	}
	var b bytes.Buffer
	if err := authorityTmpl.Execute(&b, d); err != nil {
		return "", err
	}
	name := fmt.Sprintf("report-%04d-%s.html", len(c.Entries)+1, now.UTC().Format("20060102T150405Z"))
	path := filepath.Join(c.Dir, name)
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		return "", err
	}
	return path, c.Log(CustodyEntry{Actor: actor, Action: ActionReport, File: name, SHA256: sha256Hex(b.Bytes())})
}
