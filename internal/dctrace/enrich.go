package dctrace

import (
	"encoding/json"
	"fmt"
)

// vcard dekodiert das RDAP-jCard-Format ["vcard", [["fn",{},"text","Name"], ...]].
type vcard struct {
	entries [][]any
}

func (v *vcard) UnmarshalJSON(b []byte) error {
	var arr []json.RawMessage
	if err := json.Unmarshal(b, &arr); err != nil || len(arr) < 2 {
		return nil //nolint:nilerr // fehlendes/kaputtes vcard ist kein harter Fehler
	}
	return json.Unmarshal(arr[1], &v.entries)
}

func (v vcard) value(key string) string {
	for _, e := range v.entries {
		if len(e) >= 4 {
			if name, ok := e[0].(string); ok && name == key {
				if s, ok := e[3].(string); ok {
					return s
				}
			}
		}
	}
	return ""
}

const ripestat = "https://stat.ripe.net/data"

// IPInfo buendelt Registry- und Geo-IP-Angaben zu einer IP.
type IPInfo struct {
	IP          string   `json:"ip"`
	ASN         int      `json:"asn,omitempty"`
	ASName      string   `json:"as_name,omitempty"`
	Prefix      string   `json:"prefix,omitempty"`
	NetworkName string   `json:"network_name,omitempty"`
	Org         string   `json:"org,omitempty"`
	Country     string   `json:"country,omitempty"`
	AbuseEmail  string   `json:"abuse_email,omitempty"`
	GeoCity     string   `json:"geo_city,omitempty"`
	GeoCountry  string   `json:"geo_country,omitempty"`
	GeoLat      *float64 `json:"geo_lat,omitempty"`
	GeoLon      *float64 `json:"geo_lon,omitempty"`
	Errors      []string `json:"errors,omitempty"`
}

func lookupASN(ip string, f Fetcher, info *IPInfo) error {
	var resp struct {
		Data struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN    int    `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	if err := f.GetJSON(ripestat+"/prefix-overview/data.json", map[string]string{"resource": ip}, &resp); err != nil {
		return err
	}
	info.Prefix = resp.Data.Resource
	if len(resp.Data.ASNs) > 0 {
		info.ASN = resp.Data.ASNs[0].ASN
		info.ASName = resp.Data.ASNs[0].Holder
	}
	return nil
}

func lookupGeo(ip string, f Fetcher, info *IPInfo) error {
	var resp struct {
		Data struct {
			LocatedResources []struct {
				Locations []struct {
					City      string   `json:"city"`
					Country   string   `json:"country"`
					Latitude  *float64 `json:"latitude"`
					Longitude *float64 `json:"longitude"`
				} `json:"locations"`
			} `json:"located_resources"`
		} `json:"data"`
	}
	if err := f.GetJSON(ripestat+"/maxmind-geo-lite/data.json", map[string]string{"resource": ip}, &resp); err != nil {
		return err
	}
	for _, r := range resp.Data.LocatedResources {
		for _, loc := range r.Locations {
			if loc.Latitude != nil {
				info.GeoLat, info.GeoLon = loc.Latitude, loc.Longitude
				info.GeoCity, info.GeoCountry = loc.City, loc.Country
				return nil
			}
		}
	}
	return nil
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VcardArray vcard        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func lookupRDAP(ip string, f Fetcher, info *IPInfo) error {
	var resp struct {
		Name     string       `json:"name"`
		Country  string       `json:"country"`
		Entities []rdapEntity `json:"entities"`
	}
	if err := f.GetJSON("https://rdap.org/ip/"+ip, nil, &resp); err != nil {
		return err
	}
	info.NetworkName = resp.Name
	if info.Country == "" {
		info.Country = resp.Country
	}
	var walk func(es []rdapEntity)
	walk = func(es []rdapEntity) {
		for _, e := range es {
			if hasRole(e.Roles, "abuse") && info.AbuseEmail == "" {
				info.AbuseEmail = e.VcardArray.value("email")
			}
			if (hasRole(e.Roles, "registrant") || hasRole(e.Roles, "administrative")) && info.Org == "" {
				info.Org = e.VcardArray.value("fn")
			}
			walk(e.Entities)
		}
	}
	walk(resp.Entities)
	return nil
}

func hasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// EnrichIP reichert eine IP an. Netzwerkfehler brechen den Lauf nicht ab,
// sondern landen in Errors.
func EnrichIP(ip string, f Fetcher) *IPInfo {
	info := &IPInfo{IP: ip}
	steps := []struct {
		name string
		fn   func(string, Fetcher, *IPInfo) error
	}{
		{"lookup_asn", lookupASN},
		{"lookup_rdap", lookupRDAP},
		{"lookup_geo", lookupGeo},
	}
	for _, s := range steps {
		if err := s.fn(ip, f, info); err != nil {
			info.Errors = append(info.Errors, fmt.Sprintf("%s: %v", s.name, err))
		}
	}
	return info
}
