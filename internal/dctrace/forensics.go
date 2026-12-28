package dctrace

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ForensicReport ist das Ergebnis der lokalen Auswertung eines autorisierten Systems.
type ForensicReport struct {
	System     string         `json:"system"`
	Root       string         `json:"root"`
	Live       bool           `json:"live"` // true: laufendes System, false: eingehaengtes Abbild
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at"`
	AuthSeq    int            `json:"authorization_seq"` // Eintrag der Beweiskette
	Files      []ForensicFile `json:"files"`
	Findings   []Finding      `json:"findings"`
	RemoteIPs  []ForensicIP   `json:"remote_ips"`
	Truncated  map[string]int `json:"truncated,omitempty"` // Kategorie -> nicht aufgefuehrte Funde
	Errors     []string       `json:"errors,omitempty"`
}

// ForensicFile ist eine gelesene Datei mit Hash der Rohdaten.
type ForensicFile struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
	SHA256  string `json:"sha256"`
}

// Finding ist eine Auffaelligkeit. Sie ist ein Hinweis, kein Beweis fuer eine Kompromittierung.
type Finding struct {
	Severity string `json:"severity"` // hoch, mittel, info
	Category string `json:"category"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Detail   string `json:"detail"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// ForensicIP ist eine oeffentliche Gegenstelle, die in Funden auftauchte.
type ForensicIP struct {
	IP    string   `json:"ip"`
	Count int      `json:"count"`
	Where []string `json:"where"`
}

// Schweregrade.
const (
	SevHigh   = "hoch"
	SevMedium = "mittel"
	SevInfo   = "info"
)

const (
	maxFindingsPerCategory = 200
	maxHashBytes           = 256 << 20
	maxExcerpt             = 300
	bruteForceThreshold    = 20
)

var (
	sshFailed   = regexp.MustCompile(`sshd.*(Failed \S+ for (?:invalid user )?|Invalid user )(\S*) from ([0-9a-fA-F:.]+)`)
	sshAccepted = regexp.MustCompile(`sshd.*Accepted (\S+) for (\S+) from ([0-9a-fA-F:.]+)`)
	webClient   = regexp.MustCompile(`^(?:\S+:\d+ )?([0-9a-fA-F:.]+) \S+ \S+ \[`)

	webPatterns = []struct {
		re   *regexp.Regexp
		what string
	}{
		{regexp.MustCompile(`(?i)\$\{(?:jndi:|\$\{)`), "Log4Shell-Versuch"},
		{regexp.MustCompile(`(?i)(?:\.\./|%2e%2e(?:/|%2f)|\.\.%2f){2,}`), "Verzeichnisdurchlauf"},
		{regexp.MustCompile(`(?i)(?:;|\||%7c|%3b|=)\s*(?:wget|curl)(?:\+|%20|\s)`), "Befehlseinschleusung mit Nachladen"},
		{regexp.MustCompile(`(?i)[?&](?:cmd|exec|shell)=`), "moeglicher Webshell-Aufruf"},
	}
	persistPatterns = []struct {
		re   *regexp.Regexp
		what string
	}{
		{regexp.MustCompile(`(?:curl|wget)\b.*\|\s*(?:\S*/)?(?:ba|da|z)?sh\b`), "laedt Code aus dem Netz und fuehrt ihn aus"},
		{regexp.MustCompile(`/dev/(?:tcp|udp)/`), "Shell-Netzwerkverbindung (Reverse-Shell-Muster)"},
		{regexp.MustCompile(`base64\s+(?:-d|--decode)`), "dekodiert versteckten Code"},
		{regexp.MustCompile(`(?:^|[\s"'=;])/(?:tmp|var/tmp|dev/shm)/\S+`), "startet oder nutzt Datei aus temporaerem Verzeichnis"},
	}

	authLogs   = []string{"var/log/auth.log*", "var/log/secure*"}
	webLogs    = []string{"var/log/nginx/*access*", "var/log/apache2/*access*", "var/log/httpd/*access*"}
	persistent = []string{
		"etc/crontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*", "etc/cron.weekly/*", "etc/cron.monthly/*",
		"var/spool/cron/*", "var/spool/cron/crontabs/*", "etc/systemd/system/*.service", "etc/systemd/system/*.timer",
		"etc/rc.local", "etc/profile.d/*", "root/.bashrc", "root/.profile", "home/*/.bashrc", "home/*/.profile",
	}
	authKeys = []string{"root/.ssh/authorized_keys", "home/*/.ssh/authorized_keys"}
	tempDirs = []string{"tmp", "var/tmp", "dev/shm"}
)

type forensicRun struct {
	root   string
	rep    *ForensicReport
	counts map[string]int
	ips    map[string]*ForensicIP
	seen   map[string]bool
}

// SystemName liest den Hostnamen des auszuwertenden Systems: beim laufenden System
// vom Kernel, bei einem Abbild aus dessen etc/hostname.
func SystemName(root string) (string, error) {
	if filepath.Clean(root) == "/" {
		return os.Hostname()
	}
	run := &forensicRun{root: filepath.Clean(root)}
	p, err := run.resolve("etc/hostname")
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// RunForensics wertet ein System lokal und nur lesend aus. Es setzt eine gueltige
// Autorisierung fuer system in der Fallakte voraus und nutzt kein Netzwerk.
// Zusaetzliche Logdateien (extraLogs) sind Pfade innerhalb von root.
func RunForensics(c *Case, root, system string, extraLogs []string, actor string) (*ForensicReport, error) {
	auth, err := c.AuthorizationFor(system)
	if err != nil {
		return nil, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	if root, err = filepath.Abs(root); err != nil {
		return nil, err
	}
	caseDir, err := filepath.EvalSymlinks(c.Dir)
	if err != nil {
		return nil, err
	}
	if caseDir, err = filepath.Abs(caseDir); err != nil {
		return nil, err
	}
	live := root == "/"
	if !live && within(root, caseDir) {
		return nil, fmt.Errorf("die Fallakte liegt im untersuchten Abbild %s; bitte ausserhalb ablegen", root)
	}
	if err := c.Log(CustodyEntry{Actor: actor, Action: ActionForensics, Data: map[string]string{
		"system": system, "wurzel": root, "autorisierung": strconv.Itoa(auth.Seq)}}); err != nil {
		return nil, err
	}

	r := &forensicRun{root: root, counts: map[string]int{}, ips: map[string]*ForensicIP{}, seen: map[string]bool{},
		rep: &ForensicReport{System: system, Root: root, Live: live, AuthSeq: auth.Seq,
			StartedAt: c.now().UTC().Format(time.RFC3339)}}
	r.authLogs()
	r.eachFile(webLogs, r.webLog)
	r.eachFile(extraLogs, r.extraLog)
	r.accounts()
	r.persistence()
	r.tempFiles()
	if live {
		r.processes()
	}
	r.finish()
	r.rep.FinishedAt = c.now().UTC().Format(time.RFC3339)
	return r.rep, nil
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && filepath.IsLocal(rel)
}

// resolve folgt Symlinks und verhindert, dass ein Link im Abbild auf den
// Rechner des Ermittlers zeigt.
func (r *forensicRun) resolve(rel string) (string, error) {
	p, err := filepath.EvalSymlinks(filepath.Join(r.root, rel))
	if err != nil {
		return "", err
	}
	if !within(r.root, p) {
		return "", fmt.Errorf("%s zeigt aus dem Abbild heraus", rel)
	}
	return p, nil
}

func (r *forensicRun) fail(what string, err error) {
	r.rep.Errors = append(r.rep.Errors, fmt.Sprintf("%s: %v", what, err))
}

func (r *forensicRun) find(f Finding) {
	r.counts[f.Category]++
	if r.counts[f.Category] > maxFindingsPerCategory {
		if r.rep.Truncated == nil {
			r.rep.Truncated = map[string]int{}
		}
		r.rep.Truncated[f.Category]++
		return
	}
	if rs := []rune(f.Excerpt); len(rs) > maxExcerpt {
		f.Excerpt = string(rs[:maxExcerpt]) + "…"
	}
	r.rep.Findings = append(r.rep.Findings, f)
}

func (r *forensicRun) remote(ip, where string) {
	parsed := net.ParseIP(ip)
	if parsed == nil || !IsPublic(ip) {
		return
	}
	ip = parsed.String()
	s, ok := r.ips[ip]
	if !ok {
		s = &ForensicIP{IP: ip}
		r.ips[ip] = s
	}
	s.Count++
	if !containsStr(s.Where, where) {
		s.Where = append(s.Where, where)
	}
}

func (r *forensicRun) finish() {
	for _, s := range r.ips {
		r.rep.RemoteIPs = append(r.rep.RemoteIPs, *s)
	}
	sort.Slice(r.rep.RemoteIPs, func(i, j int) bool {
		a, b := r.rep.RemoteIPs[i], r.rep.RemoteIPs[j]
		return a.Count > b.Count || a.Count == b.Count && a.IP < b.IP
	})
	rank := map[string]int{SevHigh: 0, SevMedium: 1, SevInfo: 2}
	sort.SliceStable(r.rep.Findings, func(i, j int) bool {
		return rank[r.rep.Findings[i].Severity] < rank[r.rep.Findings[j].Severity]
	})
}

// eachFile ruft fn fuer jede Zeile jeder passenden Datei auf (gzip wird entpackt).
func (r *forensicRun) eachFile(patterns []string, fn func(path string, line int, text string)) {
	for _, pat := range patterns {
		pat = strings.TrimPrefix(filepath.Clean("/"+pat), "/")
		// Die Wurzel darf keine Glob-Zeichen beisteuern, deshalb os.DirFS.
		matches, err := fs.Glob(os.DirFS(r.root), pat)
		if err != nil {
			r.fail(pat, err)
			continue
		}
		if len(matches) == 0 && !strings.Contains(pat, "*") {
			if _, err := os.Lstat(filepath.Join(r.root, pat)); err != nil && !os.IsNotExist(err) {
				r.fail("/"+pat, err)
			}
		}
		for _, m := range matches {
			if err := r.scanFile(m, fn); err != nil {
				r.fail("/"+m, err)
			}
		}
	}
}

func (r *forensicRun) scanFile(rel string, fn func(string, int, string)) error {
	p, err := r.resolve(rel)
	if err != nil {
		return err
	}
	if r.seen[p] {
		return nil
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return err
	}
	r.seen[p] = true
	fh, err := os.Open(p)
	if err != nil {
		return err
	}
	defer fh.Close()
	h := sha256.New()
	raw := io.TeeReader(fh, h)
	var in io.Reader = raw
	var scanErr error
	if strings.HasSuffix(p, ".gz") {
		in, scanErr = gzip.NewReader(raw)
	}
	if scanErr == nil {
		scanErr = scanLines(in, func(n int, text string) { fn("/"+rel, n, text) })
	}
	if _, err := io.Copy(io.Discard, raw); err != nil { // Rest mithashen
		return err
	}
	r.rep.Files = append(r.rep.Files, ForensicFile{Path: "/" + rel, Size: st.Size(),
		ModTime: st.ModTime().UTC().Format(time.RFC3339), SHA256: hex.EncodeToString(h.Sum(nil))})
	return scanErr
}

// scanLines liest beliebig lange Zeilen; jenseits von 1 MiB wird der Rest der Zeile verworfen.
func scanLines(in io.Reader, fn func(int, string)) error {
	br := bufio.NewReaderSize(in, 64*1024)
	var buf []byte
	for n := 1; ; {
		part, more, err := br.ReadLine()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(buf) < 1<<20 {
			buf = append(buf, part...)
		}
		if more {
			continue
		}
		fn(n, string(buf))
		buf = buf[:0]
		n++
	}
}

func (r *forensicRun) authLogs() {
	type login struct {
		path, user, method, text string
		line                     int
	}
	failed := map[string]int{}
	invalid := map[string]int{}
	users := map[string]map[string]bool{}
	accepted := map[string][]login{}
	r.eachFile(authLogs, func(path string, n int, text string) {
		if m := sshFailed.FindStringSubmatch(text); m != nil {
			ip := m[3]
			if strings.HasPrefix(m[1], "Failed") {
				failed[ip]++
			} else {
				invalid[ip]++
			}
			if users[ip] == nil {
				users[ip] = map[string]bool{}
			}
			users[ip][m[2]] = true
			r.remote(ip, "SSH-Fehlversuch")
		} else if m := sshAccepted.FindStringSubmatch(text); m != nil {
			accepted[m[3]] = append(accepted[m[3]], login{path, m[2], m[1], text, n})
			r.remote(m[3], "SSH-Anmeldung")
		}
	})
	// sshd schreibt je nach Konfiguration eine oder beide Zeilen pro Versuch, nicht doppelt zaehlen.
	for ip, n := range invalid {
		failed[ip] = max(failed[ip], n)
	}
	for _, ip := range sortedMapKeys(failed) {
		if failed[ip] >= bruteForceThreshold {
			r.find(Finding{Severity: SevMedium, Category: "ssh-brute-force",
				Detail: fmt.Sprintf("%d fehlgeschlagene Anmeldungen von %s mit %d Benutzernamen", failed[ip], ip, len(users[ip]))})
		}
	}
	for _, ip := range sortedMapKeys(accepted) {
		for _, l := range accepted[ip] {
			sev, detail := SevInfo, fmt.Sprintf("Anmeldung als %s von %s per %s", l.user, ip, l.method)
			if failed[ip] >= bruteForceThreshold {
				sev = SevHigh
				detail += fmt.Sprintf(", dieselbe IP hat %d Fehlversuche", failed[ip])
			}
			r.find(Finding{Severity: sev, Category: "ssh-anmeldung", Path: l.path, Line: l.line, Detail: detail, Excerpt: l.text})
		}
	}
}

func (r *forensicRun) webLog(path string, n int, text string) {
	for _, p := range webPatterns {
		if !p.re.MatchString(text) {
			continue
		}
		if m := webClient.FindStringSubmatch(text); m != nil {
			r.remote(m[1], "Web: "+p.what)
		}
		r.find(Finding{Severity: SevMedium, Category: "web-angriff", Path: path, Line: n, Detail: p.what, Excerpt: text})
		return
	}
}

// extraLog: vom Nutzer benannte Logs, deren Format unbekannt ist.
func (r *forensicRun) extraLog(path string, n int, text string) {
	for _, tok := range logToken.FindAllString(text, -1) {
		r.remote(stripPort(tok), "Log "+path)
	}
	r.webLog(path, n, text)
}

func (r *forensicRun) accounts() {
	r.eachFile([]string{"etc/passwd"}, func(path string, n int, text string) {
		f := strings.Split(text, ":")
		if len(f) >= 4 && f[2] == "0" && f[0] != "root" {
			r.find(Finding{Severity: SevHigh, Category: "konto", Path: path, Line: n,
				Detail: "Konto " + f[0] + " hat Root-Rechte (UID 0)"})
		}
	})
	r.eachFile(authKeys, func(path string, n int, text string) {
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			return
		}
		f := strings.Fields(text)
		r.find(Finding{Severity: SevInfo, Category: "ssh-schluessel", Path: path, Line: n,
			Detail: "hinterlegter SSH-Schluessel: " + f[len(f)-1] + " (bitte pruefen, ob bekannt)"})
	})
}

func (r *forensicRun) persistence() {
	r.eachFile(persistent, func(path string, n int, text string) {
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			return
		}
		for _, p := range persistPatterns {
			if p.re.MatchString(text) {
				r.find(Finding{Severity: SevHigh, Category: "autostart", Path: path, Line: n, Detail: p.what, Excerpt: text})
				for _, tok := range logToken.FindAllString(text, -1) {
					r.remote(stripPort(tok), "Autostart")
				}
				return
			}
		}
	})
	r.eachFile([]string{"etc/ld.so.preload"}, func(path string, n int, text string) {
		if t := strings.TrimSpace(text); t != "" && !strings.HasPrefix(t, "#") {
			r.find(Finding{Severity: SevHigh, Category: "autostart", Path: path, Line: n,
				Detail: "Bibliothek wird in jedes Programm geladen (Rootkit-Muster)", Excerpt: text})
		}
	})
}

// tempFiles meldet ausfuehrbare Dateien in temporaeren Verzeichnissen.
func (r *forensicRun) tempFiles() {
	for _, d := range tempDirs {
		base, err := r.resolve(d)
		if err != nil {
			if !os.IsNotExist(err) {
				r.fail("/"+d, err)
			}
			continue
		}
		_ = filepath.WalkDir(base, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				r.fail(p, err)
				return nil
			}
			if !e.Type().IsRegular() {
				return nil
			}
			st, err := e.Info()
			if err != nil {
				return nil // inzwischen geloescht
			}
			kind := ""
			if isELF(p) {
				kind = "Programm (ELF)"
			} else if st.Mode()&0o111 != 0 {
				kind = "ausfuehrbare Datei"
			} else {
				return nil
			}
			rel, _ := filepath.Rel(r.root, p)
			sum := "zu gross, nicht gehasht"
			if st.Size() <= maxHashBytes {
				h, err := hashFile(p)
				if err != nil {
					r.fail("/"+rel, err)
				} else {
					sum = h
					r.rep.Files = append(r.rep.Files, ForensicFile{Path: "/" + rel, Size: st.Size(),
						ModTime: st.ModTime().UTC().Format(time.RFC3339), SHA256: h})
				}
			}
			r.find(Finding{Severity: SevMedium, Category: "temp-programm", Path: "/" + rel,
				Detail: fmt.Sprintf("%s in temporaerem Verzeichnis, geaendert %s, SHA-256 %s", kind,
					st.ModTime().UTC().Format(time.RFC3339), sum)})
			return nil
		})
	}
}

func isELF(p string) bool {
	fh, err := os.Open(p)
	if err != nil {
		return false
	}
	defer fh.Close()
	b := make([]byte, 4)
	_, err = io.ReadFull(fh, b)
	return err == nil && string(b) == "\x7fELF"
}

func hashFile(p string) (string, error) {
	fh, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// processes liest /proc des laufenden Systems: verdaechtige Programme und offene Verbindungen.
func (r *forensicRun) processes() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		r.fail("/proc", err)
		return
	}
	owner := map[string]string{} // Socket-Inode -> Prozess
	denied := 0
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err != nil || pid == os.Getpid() {
			continue
		}
		dir := "/proc/" + e.Name()
		comm, _ := os.ReadFile(dir + "/comm")
		name := fmt.Sprintf("%s (PID %s)", strings.TrimSpace(string(comm)), e.Name())
		exe, err := os.Readlink(dir + "/exe")
		if os.IsPermission(err) {
			denied++
		}
		if detail := suspiciousExe(exe); detail != "" {
			r.find(Finding{Severity: SevHigh, Category: "prozess", Path: exe, Detail: name + " " + detail})
		}
		fds, _ := os.ReadDir(dir + "/fd")
		for _, fd := range fds {
			if l, err := os.Readlink(dir + "/fd/" + fd.Name()); err == nil && strings.HasPrefix(l, "socket:[") {
				owner[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = name
			}
		}
	}
	if denied > 0 {
		r.rep.Errors = append(r.rep.Errors, fmt.Sprintf("%d Prozesse nicht lesbar, fuer ein vollstaendiges Bild als root starten", denied))
	}
	open := map[string]int{}
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fh, err := os.Open(p)
		if err != nil {
			continue // IPv6 kann abgeschaltet sein
		}
		_ = scanLines(fh, func(_ int, text string) {
			ip, port, inode, ok := parseProcTCP(text)
			if !ok || !IsPublic(ip) {
				return
			}
			who := firstNonEmpty(owner[inode], "unbekannter Prozess")
			r.remote(ip, "offene Verbindung")
			open[who+" ist verbunden mit "+net.JoinHostPort(ip, strconv.Itoa(port))]++
		})
		fh.Close()
	}
	for _, detail := range sortedMapKeys(open) {
		if n := open[detail]; n > 1 {
			detail += fmt.Sprintf(" (%d Verbindungen)", n)
		}
		r.find(Finding{Severity: SevInfo, Category: "verbindung", Detail: detail})
	}
}

func suspiciousExe(exe string) string {
	for _, d := range tempDirs {
		if strings.HasPrefix(exe, "/"+d+"/") {
			return "laeuft aus einem temporaeren Verzeichnis"
		}
	}
	if strings.HasPrefix(exe, "/memfd:") {
		return "laeuft nur im Arbeitsspeicher (memfd)"
	}
	if strings.HasSuffix(exe, " (deleted)") {
		return "laeuft, aber die Programmdatei wurde geloescht (auch nach Updates moeglich)"
	}
	return ""
}

// parseProcTCP liest eine Zeile aus /proc/net/tcp[6]; nur bestehende Verbindungen (Status 01).
func parseProcTCP(line string) (ip string, port int, inode string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 10 || f[3] != "01" {
		return
	}
	hexIP, hexPort, found := strings.Cut(f[2], ":")
	raw, err := hex.DecodeString(hexIP)
	p, perr := strconv.ParseUint(hexPort, 16, 16)
	if !found || err != nil || perr != nil || len(raw)%4 != 0 || len(raw) == 0 {
		return
	}
	// Der Kernel gibt jedes 32-Bit-Wort in Host-Reihenfolge aus.
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return net.IP(raw).String(), int(p), f[9], true
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
