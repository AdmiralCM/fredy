package dctrace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResultsToMeasurements(t *testing.T) {
	results := []map[string]any{
		{"prb_id": float64(1), "min": float64(5.0)},
		{"prb_id": float64(1), "min": float64(4.0)},
		{"prb_id": float64(2), "min": float64(-1)},
		{"prb_id": float64(3), "min": float64(9.0)},
	}
	f := newFake(map[string]any{
		"atlas.ripe.net/api/v2/probes": `{"results":[
			{"id":1,"geometry":{"coordinates":[8.68,50.11]}},
			{"id":3,"geometry":{"coordinates":[4.9,52.37]}}]}`,
	})
	ms := ResultsToMeasurements(results, f)
	if len(ms) != 2 {
		t.Fatalf("got %d measurements", len(ms))
	}
	if ms[0].ProbeID != "1" || ms[0].RTTms != 4.0 || ms[0].Lat != 50.11 {
		t.Fatalf("m0 %+v", ms[0])
	}
	if ms[1].ProbeID != "3" || ms[1].RTTms != 9.0 || ms[1].Lat != 52.37 {
		t.Fatalf("m1 %+v", ms[1])
	}
}

func TestTracerouteHops(t *testing.T) {
	results := []map[string]any{{"result": []any{
		map[string]any{"hop": float64(1), "result": []any{map[string]any{"from": "10.0.0.1"}, map[string]any{"from": "10.0.0.1"}}},
		map[string]any{"hop": float64(2), "result": []any{map[string]any{"x": "*"}}},
		map[string]any{"hop": float64(3), "result": []any{map[string]any{"from": "192.0.2.3"}}},
	}}}
	paths := TracerouteHops(results)
	if len(paths) != 1 || len(paths[0]) != 2 || paths[0][0] != "10.0.0.1" || paths[0][1] != "192.0.2.3" {
		t.Fatalf("got %v", paths)
	}
}

func TestNearbyProbes(t *testing.T) {
	f := newFake(map[string]any{"probes": `{"results":[{"id":11},{"id":12}]}`})
	ids, err := NearbyProbeIDs(50.1, 8.7, 150, f, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != 11 {
		t.Fatalf("ids %v", ids)
	}
	if f.calls[0].params["radius"] != "50.1,8.7:150" {
		t.Fatalf("radius param %q", f.calls[0].params["radius"])
	}
}

func TestLoadMeasurementsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	os.WriteFile(path, []byte(`[{"lat":50.1,"lon":8.6,"rtt_ms":1.2},{"probe_id":"x","lat":52,"lon":4.9,"rtt_ms":7}]`), 0o644)
	ms, err := LoadMeasurementsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].ProbeID != "0" || ms[1].ProbeID != "x" {
		t.Fatalf("got %+v", ms)
	}
}
