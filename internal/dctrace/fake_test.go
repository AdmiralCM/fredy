package dctrace

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// fakeFetcher ersetzt das Netzwerk: ein URL-Teilstring -> Antwort (String) oder Fehler.
type fakeFetcher struct {
	routes map[string]any // Wert: string (Body) oder error
	calls  []call
}

type call struct {
	url    string
	params map[string]string
}

func newFake(routes map[string]any) *fakeFetcher {
	return &fakeFetcher{routes: routes}
}

func (f *fakeFetcher) find(url string) (string, error) {
	// Laengste passende Route zuerst, damit "/netfac" vor "/net" greift.
	keys := make([]string, 0, len(f.routes))
	for k := range f.routes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if strings.Contains(url, k) {
			switch v := f.routes[k].(type) {
			case error:
				return "", v
			case string:
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("no route for %s", url)
}

func (f *fakeFetcher) GetJSON(url string, params map[string]string, out any) error {
	f.calls = append(f.calls, call{url, params})
	body, err := f.find(url)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(body), out)
}

func (f *fakeFetcher) GetText(url string) (string, error) {
	f.calls = append(f.calls, call{url, nil})
	return f.find(url)
}

func (f *fakeFetcher) PostJSON(url string, payload any, headers map[string]string, out any) error {
	f.calls = append(f.calls, call{url, nil})
	body, err := f.find(url)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal([]byte(body), out)
}
