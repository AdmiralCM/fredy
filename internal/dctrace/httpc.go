package dctrace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const userAgent = "dctrace/0.1 (+passive threat-intel research tool)"

// Fetcher kapselt HTTP, damit Tests das Netzwerk ersetzen koennen.
type Fetcher interface {
	GetJSON(u string, params map[string]string, out any) error
	GetText(u string) (string, error)
	PostJSON(u string, payload any, headers map[string]string, out any) error
}

// SourceRecord haelt fest, welche oeffentliche Quelle wann abgefragt wurde und
// welchen Hash die Antwort hatte. Zugangsdaten (Header) werden nie erfasst.
type SourceRecord struct {
	Time   string `json:"time"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	SHA256 string `json:"sha256,omitempty"` // Hash des Antwort-Bodys
	Error  string `json:"error,omitempty"`
}

// HTTPFetcher nutzt nur die Standardbibliothek und protokolliert jeden Abruf in Sources.
type HTTPFetcher struct {
	Client  *http.Client
	Sources []SourceRecord
}

// NewHTTPFetcher baut einen Fetcher mit Timeout.
func NewHTTPFetcher() *HTTPFetcher {
	return &HTTPFetcher{Client: &http.Client{Timeout: 15 * time.Second}}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func withParams(u string, params map[string]string) string {
	if len(params) == 0 {
		return u
	}
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + q.Encode()
}

func (f *HTTPFetcher) do(req *http.Request) ([]byte, error) {
	rec := SourceRecord{Time: time.Now().UTC().Format(time.RFC3339), Method: req.Method, URL: req.URL.String()}
	body, err := f.fetch(req, &rec)
	if err != nil {
		rec.Error = err.Error()
	}
	f.Sources = append(f.Sources, rec)
	return body, err
}

func (f *HTTPFetcher) fetch(req *http.Request, rec *SourceRecord) ([]byte, error) {
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rec.Status = resp.StatusCode
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	rec.SHA256 = sha256Hex(body)
	if resp.StatusCode >= 400 {
		return nil, &HTTPError{Status: resp.StatusCode, URL: req.URL.String()}
	}
	return body, nil
}

// HTTPError steht fuer einen HTTP-Status >= 400.
type HTTPError struct {
	Status int
	URL    string
}

func (e *HTTPError) Error() string {
	return http.StatusText(e.Status) + " (" + e.URL + ")"
}

// GetJSON holt und dekodiert JSON.
func (f *HTTPFetcher) GetJSON(u string, params map[string]string, out any) error {
	req, err := http.NewRequest(http.MethodGet, withParams(u, params), nil)
	if err != nil {
		return err
	}
	body, err := f.do(req)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// GetText holt Rohtext.
func (f *HTTPFetcher) GetText(u string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	body, err := f.do(req)
	return string(body), err
}

// PostJSON sendet JSON und dekodiert die Antwort (falls out != nil).
func (f *HTTPFetcher) PostJSON(u string, payload any, headers map[string]string, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	body, err := f.do(req)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(body, out)
}
