package dctrace

import (
	"math"
	"testing"
)

var targetFRA = [2]float64{50.11, 8.68}

var probes = map[string][2]float64{
	"ams": {52.37, 4.90}, "par": {48.86, 2.35}, "lon": {51.51, -0.13},
	"waw": {52.23, 21.01}, "mil": {45.46, 9.19}, "cph": {55.68, 12.57}, "vie": {48.21, 16.37},
}

func synth(target [2]float64, inflation, extra float64) []Measurement {
	var out []Measurement
	for id, p := range probes {
		d := HaversineKm(p[0], p[1], target[0], target[1])
		out = append(out, Measurement{id, p[0], p[1], 2*d*inflation/200.0 + extra})
	}
	return out
}

func TestHaversineKnownDistance(t *testing.T) {
	got := HaversineKm(50.11, 8.68, 52.52, 13.40) // Frankfurt-Berlin ~424 km
	if math.Abs(got-424) > 10 {
		t.Fatalf("got %.1f, want ~424", got)
	}
}

func TestMaxDistanceBound(t *testing.T) {
	if got := (Measurement{RTTms: 10}).maxDistanceKm(); got != 1000 {
		t.Fatalf("got %v want 1000", got)
	}
}

func TestTargetInsideRegion(t *testing.T) {
	est := Multilaterate(synth(targetFRA, 1.4, 1.0))
	if est == nil {
		t.Fatal("nil estimate")
	}
	if d := HaversineKm(est.Lat, est.Lon, targetFRA[0], targetFRA[1]); d > est.RadiusKm {
		t.Fatalf("target %.0f km outside radius %.0f km", d, est.RadiusKm)
	}
	if est.Relaxation != 1.0 {
		t.Fatalf("unexpected relaxation %v", est.Relaxation)
	}
}

func TestCloseProbeTightens(t *testing.T) {
	ms := append(synth(targetFRA, 1.4, 1.0), Measurement{"fra", 50.12, 8.70, 0.6})
	est := Multilaterate(ms)
	if d := HaversineKm(est.Lat, est.Lon, targetFRA[0], targetFRA[1]); d > 60 {
		t.Fatalf("estimate %.0f km off", d)
	}
	if est.RadiusKm > 80 {
		t.Fatalf("radius %.0f too large", est.RadiusKm)
	}
	if est.Confidence <= Multilaterate(synth(targetFRA, 1.4, 1.0)).Confidence {
		t.Fatal("close probe should raise confidence")
	}
}

func TestInconsistentRelaxed(t *testing.T) {
	ms := []Measurement{{"a", 52.37, 4.90, 2.0}, {"b", 48.86, 2.35, 2.0}}
	est := Multilaterate(ms)
	if est == nil {
		t.Fatal("nil")
	}
	if est.Relaxation <= 1.0 && est.FeasiblePoints != 0 {
		t.Fatal("expected relaxation or empty feasible set")
	}
	if est.Confidence >= 0.3 {
		t.Fatalf("confidence %.2f too high", est.Confidence)
	}
}

func TestNoMeasurements(t *testing.T) {
	if Multilaterate(nil) != nil {
		t.Fatal("want nil")
	}
	if Multilaterate([]Measurement{{RTTms: 0}}) != nil {
		t.Fatal("want nil for zero rtt")
	}
}

func TestDateline(t *testing.T) {
	target := [2]float64{-17.7, 178.0} // Fidschi
	pts := [][2]float64{{-18.1, 178.4}, {-16.5, 179.9}, {-17.0, -179.5}, {-18.5, 177.2}}
	var ms []Measurement
	for i, p := range pts {
		d := HaversineKm(p[0], p[1], target[0], target[1])
		ms = append(ms, Measurement{string(rune('a' + i)), p[0], p[1], 2*d*1.3/200 + 0.5})
	}
	est := Multilaterate(ms)
	if d := HaversineKm(est.Lat, est.Lon, target[0], target[1]); d > est.RadiusKm {
		t.Fatalf("target %.0f km outside radius %.0f km across dateline", d, est.RadiusKm)
	}
}
