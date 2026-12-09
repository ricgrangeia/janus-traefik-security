package storage

import (
	"fmt"
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.AccessMapReader = (*SQLiteRepository)(nil)

// accessMapCitiesSQL groups the malicious IPs of the summary CTE per city. Lat/lon 0,0
// means the GeoIP database only knew the country, so those IPs have no point.
const accessMapCitiesSQL = `
	SELECT country_code, MAX(country_name), city, AVG(latitude), AVG(longitude), COUNT(*), SUM(requests)
	FROM summary
	WHERE city <> '' AND NOT (latitude = 0 AND longitude = 0)`

const accessMapCitiesOrderSQL = `
	GROUP BY country_code, city
	ORDER BY COUNT(*) DESC, SUM(requests) DESC, country_code ASC, city ASC
	LIMIT ?`

// maliciousFilterSQL keeps the IPs whose period verdict is malicious. Only "?" reach the
// SQL text; the verdicts go as maliciousArgs.
func maliciousFilterSQL() string {
	marks := strings.Repeat("?, ", len(domain.MaliciousVerdicts()))
	return " AND verdict IN (" + strings.TrimSuffix(marks, ", ") + ")"
}

func maliciousArgs() []any {
	verdicts := domain.MaliciousVerdicts()
	out := make([]any, len(verdicts))
	for i, v := range verdicts {
		out[i] = string(v)
	}
	return out
}

// AccessMap returns the countries with malicious IPs between from and to and the
// topCities cities with most malicious IPs.
func (r *SQLiteRepository) AccessMap(from, to time.Time, topCities int) (domain.AccessMap, error) {
	switch {
	case from.After(to):
		return domain.AccessMap{}, fmt.Errorf("%w: from after to", domain.ErrInvalidAccessQuery)
	case topCities < 1:
		return domain.AccessMap{}, fmt.Errorf("%w: top cities %d", domain.ErrInvalidAccessQuery, topCities)
	}
	args := append(periodArgs(from, to), maliciousArgs()...)

	r.mu.Lock()
	defer r.mu.Unlock()

	countries, err := r.queryCountries(maliciousFilterSQL(), args)
	if err != nil {
		return domain.AccessMap{}, err
	}
	cities, err := r.queryMaliciousCities(append(args, topCities))
	if err != nil {
		return domain.AccessMap{}, err
	}
	return domain.AccessMap{Countries: countries, Cities: cities}, nil
}

// queryMaliciousCities takes the CTE period args, the malicious verdicts and the limit. The caller holds r.mu.
func (r *SQLiteRepository) queryMaliciousCities(args []any) ([]domain.CityAccess, error) {
	rows, err := r.db.Query(accessSummaryCTE+accessMapCitiesSQL+maliciousFilterSQL()+accessMapCitiesOrderSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.CityAccess{}
	for rows.Next() {
		var c domain.CityAccess
		if err := rows.Scan(&c.CountryCode, &c.CountryName, &c.City, &c.Latitude, &c.Longitude, &c.IPs, &c.Requests); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
