package app

import (
	"time"

	"github.com/janus-project/janus/domain"
)

// AccessMapService gives the world map of malicious activity for a period.
type AccessMapService struct {
	reader domain.AccessMapReader
	now    func() time.Time
}

// NewAccessMapService returns a service reading from reader.
func NewAccessMapService(reader domain.AccessMapReader) *AccessMapService {
	return &AccessMapService{reader: reader, now: time.Now}
}

// Map returns the malicious countries and the busiest cities of the period ending today (UTC).
func (s *AccessMapService) Map(period domain.AccessPeriod) (domain.AccessMap, error) {
	now := s.now()
	m, err := s.reader.AccessMap(period.FirstDay(now), domain.DayOf(now), domain.AccessMapTopCities)
	if err != nil {
		return domain.AccessMap{}, err
	}
	if m.Countries == nil {
		m.Countries = []domain.CountryAccess{}
	}
	if m.Cities == nil {
		m.Cities = []domain.CityAccess{}
	}
	return m, nil
}
