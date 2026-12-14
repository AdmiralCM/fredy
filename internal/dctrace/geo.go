package dctrace

import "math"

// Latenz-Multilateration (Constraint-Based Geolocation).
//
// Ein Ping von einer Sonde mit bekannter Position liefert eine Round-Trip-Time.
// Licht in Glasfaser schafft ca. 200 km/ms, also liegt das Ziel hoechstens
// rtt/2 * 200 km von der Sonde entfernt. Jede Messung ergibt eine Kreisscheibe;
// der Schnitt aller Scheiben ist die moegliche Region.

const (
	earthRadiusKm = 6371.0
	speedKmPerMs  = 200.0
)

// Measurement ist eine RTT-Messung von einer Sonde mit bekannter Position.
type Measurement struct {
	ProbeID string  `json:"probe_id"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	RTTms   float64 `json:"rtt_ms"`
}

func (m Measurement) maxDistanceKm() float64 {
	if m.RTTms <= 0 {
		return 0
	}
	return m.RTTms / 2.0 * speedKmPerMs
}

// GeoEstimate ist die geschaetzte Zielregion.
type GeoEstimate struct {
	Lat            float64  `json:"lat"`
	Lon            float64  `json:"lon"`
	RadiusKm       float64  `json:"radius_km"`
	Confidence     float64  `json:"confidence"`
	FeasiblePoints int      `json:"feasible_points"`
	Relaxation     float64  `json:"relaxation"`
	UsedMeasures   int      `json:"used_measurements"`
	Notes          []string `json:"notes"`
}

// HaversineKm liefert die Great-Circle-Distanz in Kilometern.
func HaversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	p1, p2 := rad(lat1), rad(lat2)
	dp := p2 - p1
	dl := rad(lon2 - lon1)
	a := math.Sin(dp/2)*math.Sin(dp/2) +
		math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * earthRadiusKm * math.Asin(math.Min(1.0, math.Sqrt(a)))
}

func rad(d float64) float64 { return d * math.Pi / 180.0 }
func deg(r float64) float64 { return r * 180.0 / math.Pi }

func boundingBox(ms []Measurement, scale float64) (latMin, latMax, lonMin, lonMax float64) {
	tightest := ms[0]
	for _, m := range ms {
		if m.maxDistanceKm() < tightest.maxDistanceKm() {
			tightest = m
		}
	}
	r := tightest.maxDistanceKm() * scale
	dlat := deg(r / earthRadiusKm)
	latMin = math.Max(-90, tightest.Lat-dlat)
	latMax = math.Min(90, tightest.Lat+dlat)
	cosLat := math.Max(0.01, math.Cos(rad(tightest.Lat)))
	dlon := deg(r / (earthRadiusKm * cosLat))
	if dlon >= 180 || latMin <= -89 || latMax >= 89 {
		return latMin, latMax, -180, 180
	}
	return latMin, latMax, tightest.Lon - dlon, tightest.Lon + dlon
}

func feasiblePoints(ms []Measurement, scale, step float64) [][2]float64 {
	latMin, latMax, lonMin, lonMax := boundingBox(ms, scale)
	var pts [][2]float64
	for lat := latMin; lat <= latMax+1e-9; lat += step {
		for lon := lonMin; lon <= lonMax+1e-9; lon += step {
			nlon := math.Mod(lon+180, 360) - 180
			ok := true
			for _, m := range ms {
				if HaversineKm(m.Lat, m.Lon, lat, nlon) > m.maxDistanceKm()*scale {
					ok = false
					break
				}
			}
			if ok {
				pts = append(pts, [2]float64{lat, nlon})
			}
		}
	}
	return pts
}

func centroid(pts [][2]float64) (float64, float64) {
	var x, y, z float64
	for _, p := range pts {
		phi, lam := rad(p[0]), rad(p[1])
		x += math.Cos(phi) * math.Cos(lam)
		y += math.Cos(phi) * math.Sin(lam)
		z += math.Sin(phi)
	}
	n := float64(len(pts))
	x, y, z = x/n, y/n, z/n
	return deg(math.Atan2(z, math.Hypot(x, y))), deg(math.Atan2(y, x))
}

// Multilaterate schaetzt die Position aus RTT-Messungen. nil, wenn keine
// verwertbare Messung vorliegt. Bei widerspruechlichen Messungen werden die
// Radien schrittweise gelockert (Relaxation > 1) und die Konfidenz gesenkt.
func Multilaterate(measurements []Measurement) *GeoEstimate {
	var ms []Measurement
	for _, m := range measurements {
		if m.RTTms > 0 {
			ms = append(ms, m)
		}
	}
	if len(ms) == 0 {
		return nil
	}
	tightest := ms[0].maxDistanceKm()
	for _, m := range ms {
		if m.maxDistanceKm() < tightest {
			tightest = m.maxDistanceKm()
		}
	}
	step := math.Min(2.0, math.Max(0.05, deg(tightest/earthRadiusKm)/15))

	scale := 1.0
	pts := feasiblePoints(ms, scale, step)
	for len(pts) == 0 && scale < 2.0 {
		scale *= 1.15
		pts = feasiblePoints(ms, scale, step)
	}
	if len(pts) == 0 {
		nearest := ms[0]
		for _, m := range ms {
			if m.RTTms < nearest.RTTms {
				nearest = m
			}
		}
		return &GeoEstimate{
			Lat: nearest.Lat, Lon: nearest.Lon, RadiusKm: nearest.maxDistanceKm(),
			Confidence: 0.05, Relaxation: scale, UsedMeasures: len(ms),
			Notes: []string{"Messungen widerspruechlich, Schaetzung = naechste Sonde"},
		}
	}
	lat, lon := centroid(pts)
	radius := step * 111.0 / 2
	for _, p := range pts {
		if d := HaversineKm(lat, lon, p[0], p[1]); d > radius {
			radius = d
		}
	}
	var notes []string
	if scale > 1.0 {
		notes = append(notes, "Radien gelockert (inkonsistente Messungen)")
	}
	return &GeoEstimate{
		Lat: lat, Lon: lon, RadiusKm: radius,
		Confidence: confidence(radius, len(ms), scale), FeasiblePoints: len(pts),
		Relaxation: scale, UsedMeasures: len(ms), Notes: notes,
	}
}

func confidence(radiusKm float64, n int, scale float64) float64 {
	size := 1.0 / (1.0 + radiusKm/300.0)
	count := 1.0 - math.Exp(-float64(n)/4.0)
	penalty := 1.0 / (scale * scale)
	return math.Max(0, math.Min(1, size*count*penalty))
}
