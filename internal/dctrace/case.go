package dctrace

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Eine Fallakte ist ein Ordner:
//
//	custody.jsonl   Beweiskette, eine Zeile pro Vorgang, per SHA-256 verkettet
//	evidence/       unveraenderte Kopien aller Beweismittel
//
// Alle Falldaten stehen in der Kette selbst. Es gibt keine zweite, ungesicherte
// Datei, die davon abweichen koennte.
const (
	custodyFile = "custody.jsonl"
	evidenceDir = "evidence"
)

// Vorgaenge in der Beweiskette.
const (
	ActionCreated   = "fall-angelegt"
	ActionAuth      = "autorisierung"
	ActionEvidence  = "beweismittel"
	ActionForensics = "forensik-start"
	ActionAbuse     = "abuse-meldung"
	ActionReport    = "report-erstellt"
)

// Arten von Beweismitteln.
const (
	KindInvestigation = "analyse"
	KindForensics     = "forensik"
	KindFile          = "datei"
	KindAbuse         = "abuse-mail"
	KindAuthDoc       = "autorisierungs-dokument"
)

// CustodyEntry ist ein Glied der Beweiskette. Hash deckt alle anderen Felder ab,
// Prev ist der Hash des Vorgaengers.
type CustodyEntry struct {
	Seq    int               `json:"seq"`
	Time   string            `json:"time"`
	Actor  string            `json:"actor"`
	Action string            `json:"action"`
	Kind   string            `json:"kind,omitempty"`
	File   string            `json:"file,omitempty"`
	SHA256 string            `json:"sha256,omitempty"`
	Data   map[string]string `json:"data,omitempty"`
	Prev   string            `json:"prev"`
	Hash   string            `json:"hash"`
}

func (e CustodyEntry) computeHash() string {
	e.Hash = ""
	b, _ := json.Marshal(e) // Map-Schluessel sortiert encoding/json, das Ergebnis ist stabil
	return sha256Hex(b)
}

// Case ist eine geoeffnete Fallakte.
type Case struct {
	Dir     string
	Entries []CustodyEntry
	now     func() time.Time
}

// CreateCase legt eine neue Fallakte an. Der Ordner darf noch keine enthalten.
func CreateCase(dir, title, reference, examiner string) (*Case, error) {
	if strings.TrimSpace(title) == "" || strings.TrimSpace(examiner) == "" {
		return nil, errors.New("titel und Bearbeiter sind Pflicht")
	}
	if _, err := os.Stat(filepath.Join(dir, custodyFile)); err == nil {
		return nil, fmt.Errorf("%s enthaelt bereits eine Fallakte", dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, evidenceDir), 0o700); err != nil {
		return nil, err
	}
	c := &Case{Dir: dir, now: time.Now}
	return c, c.Log(CustodyEntry{Actor: examiner, Action: ActionCreated,
		Data: map[string]string{"titel": title, "aktenzeichen": reference}})
}

// OpenCase laedt eine Fallakte und verweigert die Arbeit, wenn die Kette gebrochen ist.
func OpenCase(dir string) (*Case, error) {
	c, err := readCase(dir)
	if err != nil {
		return nil, err
	}
	if p := c.verifyChain(); len(p) > 0 {
		return nil, fmt.Errorf("beweiskette ist beschaedigt: %s", strings.Join(p, "; "))
	}
	return c, nil
}

func readCase(dir string) (*Case, error) {
	fh, err := os.Open(filepath.Join(dir, custodyFile))
	if err != nil {
		return nil, fmt.Errorf("keine Fallakte: %w", err)
	}
	defer fh.Close()
	c := &Case{Dir: dir, now: time.Now}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields() // sonst liessen sich ungehashte Felder einschmuggeln
		var e CustodyEntry
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("beweiskette Zeile %d unlesbar: %w", len(c.Entries)+1, err)
		}
		c.Entries = append(c.Entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(c.Entries) == 0 {
		return nil, errors.New("beweiskette ist leer")
	}
	return c, nil
}

// Log haengt einen Vorgang an die Beweiskette an.
func (c *Case) Log(e CustodyEntry) error {
	e.Seq = len(c.Entries) + 1
	e.Time = c.now().UTC().Format(time.RFC3339)
	if e.Actor == "" {
		e.Actor = c.Examiner()
	}
	e.Prev = c.HeadHash()
	// Einmal durch JSON schicken, damit ungueltiges UTF-8 vor dem Hashen normalisiert ist.
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	e = CustodyEntry{}
	if err := json.Unmarshal(raw, &e); err != nil {
		return err
	}
	e.Hash = e.computeHash()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	fh, err := os.OpenFile(filepath.Join(c.Dir, custodyFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(append(line, '\n')); err != nil {
		fh.Close()
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	c.Entries = append(c.Entries, e)
	return nil
}

// HeadHash ist der Hash des letzten Eintrags. Wer ihn ausserhalb der Akte notiert,
// kann spaeter jede Aenderung an der Kette nachweisen.
func (c *Case) HeadHash() string {
	if len(c.Entries) == 0 {
		return ""
	}
	return c.Entries[len(c.Entries)-1].Hash
}

// Examiner ist die Person, die den Fall angelegt hat.
func (c *Case) Examiner() string {
	if len(c.Entries) == 0 {
		return ""
	}
	return c.Entries[0].Actor
}

// Title und Reference kommen aus dem ersten Eintrag.
func (c *Case) Title() string     { return c.Entries[0].Data["titel"] }
func (c *Case) Reference() string { return c.Entries[0].Data["aktenzeichen"] }

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// AddEvidence kopiert Daten in die Akte, hasht sie dabei und vermerkt sie in der Kette.
func (c *Case) AddEvidence(kind, name string, r io.Reader, actor string, data map[string]string) (CustodyEntry, error) {
	name = strings.TrimLeft(unsafeName.ReplaceAllString(filepath.Base(name), "_"), ".")
	if name == "" {
		name = "datei"
	}
	rel := fmt.Sprintf("%s/%04d-%s", evidenceDir, len(c.Entries)+1, name)
	path := filepath.Join(c.Dir, filepath.FromSlash(rel))
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return CustodyEntry{}, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(fh, h), r)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = c.Log(CustodyEntry{Actor: actor, Action: ActionEvidence, Kind: kind, File: rel,
			SHA256: hex.EncodeToString(h.Sum(nil)), Data: data})
	}
	if err != nil {
		os.Remove(path) // eigene, unvollstaendige Kopie; das Original bleibt unberuehrt
		return CustodyEntry{}, err
	}
	return c.Entries[len(c.Entries)-1], nil
}

// AddFile nimmt eine vorhandene Datei als Beweismittel auf.
func (c *Case) AddFile(kind, path, actor string, data map[string]string) (CustodyEntry, error) {
	fh, err := os.Open(path)
	if err != nil {
		return CustodyEntry{}, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return CustodyEntry{}, err
	}
	if !st.Mode().IsRegular() {
		return CustodyEntry{}, fmt.Errorf("%s ist keine normale Datei", path)
	}
	d := map[string]string{"original": path, "geaendert": st.ModTime().UTC().Format(time.RFC3339)}
	for k, v := range data {
		d[k] = v
	}
	return c.AddEvidence(kind, filepath.Base(path), fh, actor, d)
}

func (c *Case) addJSON(kind, name string, v any, actor string, data map[string]string) (CustodyEntry, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return CustodyEntry{}, err
	}
	return c.AddEvidence(kind, name, bytes.NewReader(b), actor, data)
}

// AddInvestigation legt ein Analyse-Ergebnis als Beweismittel ab.
func (c *Case) AddInvestigation(r *Report, actor string) (CustodyEntry, error) {
	return c.addJSON(KindInvestigation, "analyse-"+r.Host+".json", r, actor,
		map[string]string{"indikator": r.Indicator})
}

// AddForensics legt ein Forensik-Ergebnis als Beweismittel ab.
func (c *Case) AddForensics(r *ForensicReport, actor string) (CustodyEntry, error) {
	return c.addJSON(KindForensics, "forensik-"+r.System+".json", r, actor,
		map[string]string{"system": r.System})
}

// Verify prueft Kette und Beweismittel und liefert alle gefundenen Probleme.
func (c *Case) Verify() []string {
	problems := c.verifyChain()
	known := map[string]bool{}
	for _, e := range c.Entries {
		if e.File == "" {
			continue
		}
		known[e.File] = true
		if _, err := c.readEvidence(e); err != nil {
			problems = append(problems, err.Error())
		}
	}
	files, err := os.ReadDir(filepath.Join(c.Dir, evidenceDir))
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, f := range files {
		if rel := evidenceDir + "/" + f.Name(); !known[rel] {
			problems = append(problems, rel+" steht nicht in der Beweiskette")
		}
	}
	return problems
}

func (c *Case) verifyChain() []string {
	var problems []string
	prev := ""
	for i, e := range c.Entries {
		switch {
		case e.Seq != i+1:
			problems = append(problems, fmt.Sprintf("Eintrag %d hat die Nummer %d", i+1, e.Seq))
		case e.Prev != prev:
			problems = append(problems, fmt.Sprintf("Eintrag %d schliesst nicht an den Vorgaenger an", i+1))
		case e.computeHash() != e.Hash:
			problems = append(problems, fmt.Sprintf("Eintrag %d wurde veraendert", i+1))
		}
		prev = e.Hash
	}
	if c.Entries[0].Action != ActionCreated {
		problems = append(problems, "Kette beginnt nicht mit dem Anlegen des Falls")
	}
	return problems
}

// readEvidence liest ein Beweismittel und prueft dabei seinen Hash.
func (c *Case) readEvidence(e CustodyEntry) ([]byte, error) {
	if !filepath.IsLocal(filepath.FromSlash(e.File)) {
		return nil, fmt.Errorf("%s liegt ausserhalb der Akte", e.File)
	}
	b, err := os.ReadFile(filepath.Join(c.Dir, filepath.FromSlash(e.File)))
	if err != nil {
		return nil, fmt.Errorf("%s fehlt oder ist unlesbar", e.File)
	}
	if sha256Hex(b) != e.SHA256 {
		return nil, fmt.Errorf("%s wurde veraendert (Hash stimmt nicht)", e.File)
	}
	return b, nil
}

func loadKind[T any](c *Case, kind string) ([]*T, error) {
	var out []*T
	for _, e := range c.Entries {
		if e.Action != ActionEvidence || e.Kind != kind {
			continue
		}
		b, err := c.readEvidence(e)
		if err != nil {
			return nil, err
		}
		v := new(T)
		if err := json.Unmarshal(b, v); err != nil {
			return nil, fmt.Errorf("%s: %w", e.File, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// Investigations liefert alle Analysen des Falls, die aelteste zuerst.
func (c *Case) Investigations() ([]*Report, error) {
	return loadKind[Report](c, KindInvestigation)
}

// Forensics liefert alle Forensik-Ergebnisse des Falls.
func (c *Case) Forensics() ([]*ForensicReport, error) {
	return loadKind[ForensicReport](c, KindForensics)
}
