package dctrace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func newTestCase(t *testing.T) *Case {
	t.Helper()
	c, err := CreateCase(filepath.Join(t.TempDir(), "fall"), "C2 <script>alert(1)</script>", "1 Js 23/26", "M. Muster")
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	return c
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func courtOrder(t *testing.T, system string) Authorization {
	return Authorization{Type: AuthCourt, System: system, GrantedBy: "Amtsgericht Musterstadt", Reference: "2 Gs 45/26",
		Date: "2026-12-20", ValidUntil: "2027-01-20", Scope: "Logdateien und Autostart",
		Document: writeFile(t, filepath.Join(t.TempDir(), "beschluss.pdf"), "Beschluss", 0o600)}
}

func addTestInvestigation(t *testing.T, c *Case) {
	t.Helper()
	r := Investigate("hxxp://c2[.]example/x", newFake(pdbRoutes()), Options{Resolver: staticResolver, CloudRanges: awsRanges(t)})
	r.Sources = append(r.Sources, SourceRecord{Method: "GET", URL: "https://rdap.org/ip/3.121.10.20", SHA256: "abc123"})
	if _, err := c.AddInvestigation(r, ""); err != nil {
		t.Fatal(err)
	}
}

func TestCustodyChainSurvivesReopen(t *testing.T) {
	c := newTestCase(t)
	if _, err := c.AddEvidence(KindFile, "../../böse datei\xff.log", strings.NewReader("x"), "A\xffB", map[string]string{"k": "<&>\xff"}); err != nil {
		t.Fatal(err)
	}
	re, err := OpenCase(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if p := re.Verify(); len(p) > 0 {
		t.Fatalf("problems %v", p)
	}
	if f := re.Entries[1].File; strings.Contains(f, "..") || !strings.HasPrefix(f, "evidence/0002-") {
		t.Fatalf("file %q", f)
	}
}

func TestCustodyDetectsTampering(t *testing.T) {
	t.Run("evidence", func(t *testing.T) {
		c := newTestCase(t)
		e, err := c.AddEvidence(KindFile, "a.log", strings.NewReader("original"), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(c.Dir, e.File)
		_ = os.Chmod(p, 0o600)
		writeFile(t, p, "gefaelscht", 0o600)
		if len(c.Verify()) != 1 {
			t.Fatalf("problems %v", c.Verify())
		}
		if _, err := c.WriteAuthorityReport(""); err == nil {
			t.Fatal("report from tampered case")
		}
	})
	t.Run("unlisted file", func(t *testing.T) {
		c := newTestCase(t)
		writeFile(t, filepath.Join(c.Dir, "evidence", "extra"), "x", 0o600)
		if len(c.Verify()) != 1 {
			t.Fatalf("problems %v", c.Verify())
		}
	})
	for name, edit := range map[string]func(string) string{
		"edit":   func(s string) string { return strings.Replace(s, "M. Muster", "X. Anders", 1) },
		"extra":  func(s string) string { return strings.Replace(s, `{"seq"`, `{"notiz":"x","seq"`, 1) },
		"delete": func(s string) string { return s[strings.Index(s, "\n")+1:] },
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestCase(t)
			if err := c.Log(CustodyEntry{Action: "test"}); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(c.Dir, custodyFile)
			b, _ := os.ReadFile(p)
			writeFile(t, p, edit(string(b)), 0o600)
			if _, err := OpenCase(c.Dir); err == nil {
				t.Fatal("tampering not detected")
			}
		})
	}
}

func TestCreateCaseDoesNotOverwrite(t *testing.T) {
	c := newTestCase(t)
	if _, err := CreateCase(c.Dir, "neu", "", "x"); err == nil {
		t.Fatal("existing case overwritten")
	}
}

func TestCourtOrderNeedsAllDetails(t *testing.T) {
	c := newTestCase(t)
	full := courtOrder(t, "web01")
	for _, strip := range []func(*Authorization){
		func(a *Authorization) { a.Document = "" }, func(a *Authorization) { a.Reference = "" },
		func(a *Authorization) { a.Scope = "" }, func(a *Authorization) { a.ValidUntil = "" },
		func(a *Authorization) { a.GrantedBy = "" }, func(a *Authorization) { a.System = " " },
		func(a *Authorization) { a.Date = "20.12.2026" }, func(a *Authorization) { a.Type = "egal" },
	} {
		a := full
		strip(&a)
		if err := c.Authorize(a, ""); err == nil {
			t.Fatalf("accepted %+v", a)
		}
	}
	if err := c.Authorize(full, ""); err != nil {
		t.Fatal(err)
	}
	if !c.HasCourtOrder() {
		t.Fatal("court order missing")
	}
}

func TestAuthorizationForChecksSystemAndDates(t *testing.T) {
	c := newTestCase(t)
	if err := c.Authorize(courtOrder(t, "web01"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuthorizationFor("WEB01"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuthorizationFor("web02"); err == nil {
		t.Fatal("other system accepted")
	}
	for _, day := range []string{"2026-12-19", "2027-01-21"} {
		d, _ := time.Parse(dateLayout, day)
		c.now = func() time.Time { return d }
		if _, err := c.AuthorizationFor("web01"); err == nil {
			t.Fatalf("accepted on %s", day)
		}
	}
}

func TestAuthorityReport(t *testing.T) {
	c := newTestCase(t)
	addTestInvestigation(t, c)
	if err := c.Authorize(courtOrder(t, "web01"), ""); err != nil {
		t.Fatal(err)
	}
	head := c.HeadHash()
	p, err := c.WriteAuthorityReport("")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	html := string(b)
	for _, want := range []string{"1 Js 23/26", "M. Muster", "Richterliche Anordnung", "2 Gs 45/26", "Amtsgericht Musterstadt",
		"3.121.10.20", "abuse@amazonaws.com", "https://rdap.org/ip/3.121.10.20", "abc123", "c2.example -&gt; 3.121.10.20", head} {
		if !strings.Contains(html, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Error("title not escaped")
	}
	if problems := c.Verify(); len(problems) > 0 {
		t.Fatalf("problems %v", problems)
	}
}
