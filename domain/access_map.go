package domain

import "time"

// AccessMapTopCities is how many cities the access map marks.
const AccessMapTopCities = 20

// CityAccess is how many malicious IPs and requests came from one city in a period.
type CityAccess struct {
	CountryCode, CountryName, City string
	Latitude, Longitude            float64
	IPs, Requests                  int
}

// AccessMap is the malicious activity of a period per country and in the busiest cities.
type AccessMap struct {
	Countries []CountryAccess // IPs and Requests count malicious IPs only
	Cities    []CityAccess
}

// AccessMapReader reads the malicious activity of a period for the world map.
type AccessMapReader interface {
	// AccessMap returns the countries with malicious IPs between from and to and the topCities busiest cities.
	AccessMap(from, to time.Time, topCities int) (AccessMap, error)
}
