package dctrace

import "testing"

func ptr(v float64) *float64 { return &v }

func baseFacs() []Facility {
	return []Facility{
		{ID: 1, Name: "Equinix FR5 - Frankfurt, KleyerStrasse", City: "Frankfurt", Country: "DE", Lat: ptr(50.1008), Lon: ptr(8.6302)},
		{ID: 2, Name: "Digital Realty FRA8", City: "Frankfurt", Country: "DE", Lat: ptr(50.1186), Lon: ptr(8.7315)},
		{ID: 3, Name: "NTT Frankfurt 1 Data Center", City: "Frankfurt", Country: "DE", Lat: ptr(50.0941), Lon: ptr(8.6512), Clli: "FRNKGE01"},
		{ID: 4, Name: "Equinix AM3", City: "Amsterdam", Country: "NL", Lat: ptr(52.3030), Lon: ptr(4.9385)},
	}
}

var fraEst = &GeoEstimate{Lat: 50.11, Lon: 8.68, RadiusKm: 40, Confidence: 0.7, UsedMeasures: 12, Relaxation: 1}

func TestFacilityCodes(t *testing.T) {
	facs := baseFacs()
	if !facilityCodes(facs[0])["fr5"] {
		t.Error("expected fr5")
	}
	if !facilityCodes(facs[1])["fra8"] {
		t.Error("expected fra8")
	}
	if !facilityCodes(facs[2])["frnkge01"] {
		t.Error("expected frnkge01")
	}
}

func TestRouterNamesPinBuilding(t *testing.T) {
	facs := RankFacilities(baseFacs(), fraEst)
	pin := Pinpoint(facs, fraEst, []string{"ae3.cr1.fra8.example.net", "xe-0-1.core.example.net"})
	if pin == nil || pin.Method != "traceroute-rdns" {
		t.Fatalf("method %+v", pin)
	}
	if pin.Facility.Name != "Digital Realty FRA8" || pin.RadiusKm != 1.0 {
		t.Fatalf("got %+v", pin.Facility)
	}
}

func TestAmbiguousReturnsCandidates(t *testing.T) {
	facs := RankFacilities(baseFacs(), fraEst)
	pin := Pinpoint(facs, fraEst, []string{"core1.example.net"})
	if pin.Method != "candidates" || pin.Facility != nil {
		t.Fatalf("got %+v", pin)
	}
	if len(pin.Candidates) != 3 {
		t.Fatalf("candidates %v", pin.Candidates)
	}
	if pin.RadiusKm >= 10 {
		t.Fatalf("radius %.1f should be tight", pin.RadiusKm)
	}
}

func TestSingleCandidate(t *testing.T) {
	est := &GeoEstimate{Lat: 52.30, Lon: 4.94, RadiusKm: 20, Relaxation: 1}
	pin := Pinpoint(RankFacilities(baseFacs(), est), est, nil)
	if pin == nil || pin.Method != "single-facility" || pin.Facility.ID != 4 {
		t.Fatalf("got %+v", pin)
	}
}

func TestNoEstimateNoPin(t *testing.T) {
	if Pinpoint(baseFacs(), nil, nil) != nil {
		t.Fatal("want nil")
	}
}

func TestLastHopHostnames(t *testing.T) {
	paths := [][]string{{"10.0.0.1", "192.0.2.1", "192.0.2.2", "192.0.2.3", "203.0.113.9"}}
	rdns := func(ip string) string {
		return map[string]string{"192.0.2.2": "ae1.fr5.example.net", "192.0.2.3": "edge.fr5.example.net"}[ip]
	}
	got := LastHopHostnames(paths, rdns, "203.0.113.9", 2)
	if len(got) != 2 || got[0] != "ae1.fr5.example.net" || got[1] != "edge.fr5.example.net" {
		t.Fatalf("got %v", got)
	}
}
