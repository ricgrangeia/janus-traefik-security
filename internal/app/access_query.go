package app

import (
	"time"

	"github.com/janus-project/janus/domain"
)

// AccessPage is one page of the access list as the dashboard shows it.
type AccessPage struct {
	Items     []AccessRow
	Total     int
	Page      int
	PageSize  int
	Countries []domain.CountryAccess
}

// AccessRow is one IP of the access list.
type AccessRow struct {
	domain.IPAccessSummary
	Blocked bool // currently blocked in the Shield
	AIBots  []domain.AIBotClaim
}

// AccessQueryService lists the IPs seen in a period with their Shield state.
type AccessQueryService struct {
	reader    domain.IPAccessReader
	isBlocked func(ip string) bool // nil = never
	bots      *AIBotService        // nil = not shown
	now       func() time.Time
}

// NewAccessQueryService returns a service reading from reader. isBlocked may be nil.
func NewAccessQueryService(reader domain.IPAccessReader, isBlocked func(string) bool) *AccessQueryService {
	return &AccessQueryService{reader: reader, isBlocked: orNever(isBlocked), now: time.Now}
}

// WithAIBots also tells which AI bots each IP claims to be.
func (s *AccessQueryService) WithAIBots(bots *AIBotService) *AccessQueryService {
	s.bots = bots
	return s
}

// List fills q.From/q.To from period (ending today, UTC) and returns the page plus the period's countries.
func (s *AccessQueryService) List(period domain.AccessPeriod, q domain.AccessQuery) (AccessPage, error) {
	now := s.now()
	q.To = domain.DayOf(now)
	q.From = period.FirstDay(now)

	items, total, err := s.reader.ListAccess(q)
	if err != nil {
		return AccessPage{}, err
	}
	countries, err := s.reader.AccessCountries(q.From, q.To)
	if err != nil {
		return AccessPage{}, err
	}

	page := AccessPage{
		Items:     make([]AccessRow, len(items)),
		Total:     total,
		Page:      q.Page,
		PageSize:  q.PageSize,
		Countries: countries,
	}
	if page.Countries == nil {
		page.Countries = []domain.CountryAccess{}
	}
	var claims map[string][]domain.AIBotClaim
	if s.bots != nil {
		ips := make([]string, len(items))
		for i, it := range items {
			ips[i] = it.IP
		}
		if claims, err = s.bots.Claims(q.From, q.To, ips); err != nil {
			return AccessPage{}, err
		}
	}
	for i, it := range items {
		page.Items[i] = AccessRow{IPAccessSummary: it, Blocked: s.isBlocked(it.IP), AIBots: claims[it.IP]}
	}
	return page, nil
}
