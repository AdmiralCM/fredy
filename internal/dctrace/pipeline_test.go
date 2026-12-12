package dctrace

import (
	"encoding/json"
	"testing"
)

const (
	ripestatJSON = `{"data":{"resource":"3.120.0.0/14","asns":[{"asn":16509,"holder":"AMAZON-02"}]}}`
	geoipJSON    = `{"data":{"located_resources":[{"locations":[{"country":"NL","city":"Amsterdam","latitude":52.37,"longitude":4.89}]}]}}`
	rdapJSON     = `{"name":"AMAZON-FRA","country":"DE","entities":[
		{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Amazon.com, Inc."]]],
		 "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","abuse@amazonaws.com"]]]}]}]}`
	netJSON    = `{"data":[{"id":1418}]}`
	netfacJSON = `{"data":[{"fac_id":1},{"fac_id":2}]}`
	facJSON    = `{"data":[
		{"id":1,"name":"Equinix FR5","city":"Frankfurt","country":"DE","latitude":50.10,"longitude":8.63},
		{"id":2,"name":"Equinix DC2","city":"Ashburn","country":"US","latitude":39.02,"longitude":-77.46}]}`
)

func pdbRoutes() map[string]any {
	return map[string]any{
		"prefix-overview":          ripestatJSON,
		"maxmind-geo-lite":         geoipJSON,
		"rdap.org":                 rdapJSON,
		"peeringdb.com/api/netfac": netfacJSON,
		"peeringdb.com/api/net":    netJSON,
		"peeringdb.com/api/fac":    facJSON,
	}
}

func awsRanges(t *testing.T) []CloudRange {
	r, err := parseAWS([]byte(`{"prefixes":[{"ip_prefix":"3.120.0.0/14","region":"eu-central-1","service":"EC2"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var fraMS = []Measurement{
	{"fra", 50.12, 8.70, 0.8}, {"ams", 52.37, 4.90, 6.0}, {"par", 48.86, 2.35, 7.5},
	{"mil", 45.46, 9.19, 8.0}, {"waw", 52.23, 21.01, 14.0},
}

func staticResolver(string) []string { return []string{"3.121.10.20"} }

func TestFullInvestigation(t *testing.T) {
	f := newFake(pdbRoutes())
	rep := Investigate("hxxp://c2[.]example/gate.php", f, Options{
		Resolver:    func(string) []string { return []string{"3.121.10.20"} },
		CloudRanges: awsRanges(t), UsePeeringDB: true,
		Measurements: map[string][]Measurement{"*": fraMS},
	})
	if rep.Host != "c2.example" {
		t.Fatalf("host %q", rep.Host)
	}
	ip := rep.IPs[0]
	if ip.Info.ASN != 16509 || ip.Info.Org != "Amazon.com, Inc." {
		t.Fatalf("info %+v", ip.Info)
	}
	if ip.Info.AbuseEmail != "abuse@amazonaws.com" {
		t.Fatalf("abuse %q", ip.Info.AbuseEmail)
	}
	if ip.Cloud == nil || ip.Cloud.Region != "eu-central-1" {
		t.Fatalf("cloud %+v", ip.Cloud)
	}
	if ip.Facilities[0].Name != "Equinix FR5" || !ip.Facilities[0].InsideRegion {
		t.Fatalf("facility %+v", ip.Facilities[0])
	}
	if ip.Location == nil || ip.Location.Source != "facility:single-facility" || ip.Location.RadiusKm == nil || *ip.Location.RadiusKm != 1.0 {
		t.Fatalf("location %+v", ip.Location)
	}
	if ip.Confidence <= 0.9 {
		t.Fatalf("confidence %.2f", ip.Confidence)
	}
	if _, err := json.Marshal(rep); err != nil {
		t.Fatalf("not serializable: %v", err)
	}
}

func TestPrivateIPSkipped(t *testing.T) {
	rep := Investigate("10.1.2.3", newFake(pdbRoutes()), Options{})
	if rep.IPs[0].Verdict != "nicht oeffentlich" {
		t.Fatalf("verdict %q", rep.IPs[0].Verdict)
	}
}

func TestNetworkErrorsDoNotCrash(t *testing.T) {
	f := newFake(map[string]any{
		"stat.ripe.net": &HTTPError{Status: 500, URL: "x"},
		"rdap.org":      &HTTPError{Status: 500, URL: "x"},
	})
	rep := Investigate("185.199.108.7", f, Options{UsePeeringDB: true})
	ip := rep.IPs[0]
	if len(ip.Info.Errors) == 0 || ip.Verdict != "keine Zuordnung" || ip.Confidence != 0 {
		t.Fatalf("got verdict=%q conf=%.2f errs=%v", ip.Verdict, ip.Confidence, ip.Info.Errors)
	}
	if ip.Location != nil {
		t.Fatalf("location %+v", ip.Location)
	}
}

func TestRoughLocationCloudRegion(t *testing.T) {
	rep := Investigate("3.121.10.20", newFake(pdbRoutes()), Options{CloudRanges: awsRanges(t)})
	loc := rep.IPs[0].Location
	if loc == nil || loc.Source != "cloud-region" || loc.Lat == nil {
		t.Fatalf("location %+v", loc)
	}
}

func TestRoughLocationGeoIP(t *testing.T) {
	rep := Investigate("185.199.108.7", newFake(pdbRoutes()), Options{})
	ip := rep.IPs[0]
	if ip.Location.Source != "geoip-db" || ip.Location.Label != "Amsterdam, NL" {
		t.Fatalf("location %+v", ip.Location)
	}
	if ip.Confidence <= 0 {
		t.Fatalf("confidence %.2f", ip.Confidence)
	}
}

func TestRoughLocationRDAPCountry(t *testing.T) {
	f := newFake(map[string]any{"prefix-overview": ripestatJSON, "maxmind-geo-lite": `{"data":{}}`, "rdap.org": rdapJSON})
	ip := Investigate("185.199.108.7", f, Options{}).IPs[0]
	if ip.Location.Source != "rdap-country" {
		t.Fatalf("location %+v", ip.Location)
	}
}

func TestTraceroutePinsInPipeline(t *testing.T) {
	routes := pdbRoutes()
	routes["peeringdb.com/api/netfac"] = `{"data":[{"fac_id":1},{"fac_id":2},{"fac_id":3}]}`
	routes["peeringdb.com/api/fac"] = `{"data":[
		{"id":1,"name":"Equinix FR5","city":"Frankfurt","country":"DE","latitude":50.10,"longitude":8.63},
		{"id":2,"name":"Equinix DC2","city":"Ashburn","country":"US","latitude":39.02,"longitude":-77.46},
		{"id":3,"name":"Digital Realty FRA8","city":"Frankfurt","country":"DE","latitude":50.1186,"longitude":8.7315}]}`
	f := newFake(routes)
	rdns := func(ip string) string {
		if ip == "192.0.2.7" {
			return "be2.cr3.fra8.transit.example"
		}
		return ""
	}
	rep := Investigate("3.121.10.20", f, Options{
		CloudRanges: awsRanges(t), UsePeeringDB: true,
		Measurements: map[string][]Measurement{"*": fraMS},
		HopPaths:     map[string][][]string{"*": {{"192.0.2.7", "3.121.10.20"}}},
		RDNS:         rdns,
	})
	ip := rep.IPs[0]
	if ip.Pin == nil || ip.Pin.Method != "traceroute-rdns" {
		t.Fatalf("pin %+v", ip.Pin)
	}
	if ip.Location.Source != "facility:traceroute-rdns" || *ip.Location.RadiusKm != 1.0 {
		t.Fatalf("location %+v", ip.Location)
	}
}
