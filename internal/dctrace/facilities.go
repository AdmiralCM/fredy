package dctrace

import (
	"sort"
	"strconv"
)

const peeringdb = "https://www.peeringdb.com/api"

// Facility ist ein Rechenzentrum aus PeeringDB.
type Facility struct {
	ID           int      `json:"id"`
	Name         string   `json:"name"`
	City         string   `json:"city"`
	Country      string   `json:"country"`
	Lat          *float64 `json:"lat"`
	Lon          *float64 `json:"lon"`
	Aka          string   `json:"-"`
	Clli         string   `json:"-"`
	DistanceKm   *float64 `json:"distance_km,omitempty"`
	InsideRegion bool     `json:"inside_region"`
	Score        *float64 `json:"score,omitempty"`
}

// FacilitiesForASN holt die Rechenzentren, in denen das ASN bei PeeringDB peert.
func FacilitiesForASN(asn int, f Fetcher) ([]Facility, error) {
	var nets struct {
		Data []struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	if err := f.GetJSON(peeringdb+"/net", map[string]string{"asn": strconv.Itoa(asn)}, &nets); err != nil {
		return nil, err
	}
	if len(nets.Data) == 0 {
		return nil, nil
	}
	var links struct {
		Data []struct {
			FacID int `json:"fac_id"`
		} `json:"data"`
	}
	if err := f.GetJSON(peeringdb+"/netfac", map[string]string{"net_id": strconv.Itoa(nets.Data[0].ID)}, &links); err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var ids []string
	for _, l := range links.Data {
		if !seen[l.FacID] {
			seen[l.FacID] = true
			ids = append(ids, strconv.Itoa(l.FacID))
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	sort.Strings(ids)
	var facs struct {
		Data []struct {
			ID      int      `json:"id"`
			Name    string   `json:"name"`
			City    string   `json:"city"`
			Country string   `json:"country"`
			Lat     *float64 `json:"latitude"`
			Lon     *float64 `json:"longitude"`
			Aka     string   `json:"aka"`
			Clli    string   `json:"clli"`
		} `json:"data"`
	}
	if err := f.GetJSON(peeringdb+"/fac", map[string]string{"id__in": join(ids)}, &facs); err != nil {
		return nil, err
	}
	out := make([]Facility, 0, len(facs.Data))
	for _, d := range facs.Data {
		out = append(out, Facility{
			ID: d.ID, Name: d.Name, City: d.City, Country: d.Country,
			Lat: d.Lat, Lon: d.Lon, Aka: d.Aka, Clli: d.Clli,
		})
	}
	return out, nil
}

// RankFacilities sortiert Facilities nach Naehe zur Latenz-Schaetzung.
func RankFacilities(facs []Facility, est *GeoEstimate) []Facility {
	if est == nil {
		return facs
	}
	for i := range facs {
		f := &facs[i]
		if f.Lat == nil || f.Lon == nil {
			continue
		}
		d := HaversineKm(est.Lat, est.Lon, *f.Lat, *f.Lon)
		f.DistanceKm = &d
		f.InsideRegion = d <= est.RadiusKm
		s := 1.0 / (1.0 + d/max64(est.RadiusKm, 1.0))
		f.Score = &s
	}
	sort.SliceStable(facs, func(i, j int) bool {
		return scoreOf(facs[i]) > scoreOf(facs[j])
	})
	return facs
}

func scoreOf(f Facility) float64 {
	if f.Score == nil {
		return 0
	}
	return *f.Score
}

func max64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func join(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id
	}
	return out
}
