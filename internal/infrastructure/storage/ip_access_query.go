package storage

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.IPAccessReader = (*SQLiteRepository)(nil)

// verdictSeveritySQL returns a CASE that maps the verdict in col to its
// domain.Verdict.Severity, so SQL can pick and sort by "most severe" without
// a second copy of the order. The literals come from the domain constants,
// never from a request.
func verdictSeveritySQL(col string) string {
	var b strings.Builder
	b.WriteString("CASE " + col)
	for _, v := range domain.AllVerdicts() {
		b.WriteString(" WHEN '" + string(v) + "' THEN " + strconv.Itoa(v.Severity()))
	}
	b.WriteString(" ELSE -1 END")
	return b.String()
}

// accessSummaryCTE aggregates ip_daily_access per IP over a day range. It takes
// four parameters: from and to for ip_daily_access, then from and to for
// ip_daily_routers. The router of a period is summed from ip_daily_routers
// because each day's top_router says nothing about longer periods.
var accessSummaryCTE = `
	WITH period AS (SELECT * FROM ip_daily_access WHERE day BETWEEN ? AND ?),
	totals AS (
		SELECT ip, SUM(requests) AS requests, SUM(count_4xx) AS c4, SUM(count_5xx) AS c5,
		       MAX(last_seen) AS last_seen
		FROM period GROUP BY ip),
	latest AS (
		SELECT ip, country_code, country_name, city, latitude, longitude, asn, asn_org,
		       ROW_NUMBER() OVER (PARTITION BY ip ORDER BY day DESC) AS rn
		FROM period),
	worst AS (
		SELECT ip, verdict, verdict_source,
		       ROW_NUMBER() OVER (PARTITION BY ip ORDER BY ` + verdictSeveritySQL("verdict") + ` DESC, day DESC) AS rn
		FROM period),
	routers AS (
		SELECT ip, router,
		       ROW_NUMBER() OVER (PARTITION BY ip ORDER BY SUM(requests) DESC, router ASC) AS rn
		FROM ip_daily_routers WHERE day BETWEEN ? AND ? GROUP BY ip, router),
	summary AS (
		SELECT t.ip, t.requests, t.c4, t.c5, t.last_seen,
		       l.country_code, l.country_name, l.city, l.latitude, l.longitude, l.asn, l.asn_org,
		       w.verdict, w.verdict_source, COALESCE(r.router, '') AS top_router,
		       CAST(t.c4 + t.c5 AS REAL) / MAX(t.requests, 1) AS error_rate,
		       ` + verdictSeveritySQL("w.verdict") + ` AS severity
		FROM totals t
		JOIN latest l ON l.ip = t.ip AND l.rn = 1
		JOIN worst  w ON w.ip = t.ip AND w.rn = 1
		LEFT JOIN routers r ON r.ip = t.ip AND r.rn = 1)
	`

// accessFilterSQL takes country twice and verdict twice; "" means all.
const accessFilterSQL = ` WHERE (? = '' OR country_code = ?) AND (? = '' OR verdict = ?)`

const accessColumnsSQL = `SELECT ip, requests, c4, c5, last_seen,
	country_code, country_name, city, latitude, longitude, asn, asn_org,
	verdict, verdict_source, top_router FROM summary`

// accessSortColumns is the whitelist of ORDER BY expressions: only these strings ever reach the SQL text.
var accessSortColumns = map[domain.AccessSortField]string{
	domain.AccessSortIP:        "ip",
	domain.AccessSortOperator:  "asn_org",
	domain.AccessSortCountry:   "country_name",
	domain.AccessSortCity:      "city",
	domain.AccessSortRequests:  "requests",
	domain.AccessSortErrorRate: "error_rate",
	domain.AccessSortTopRouter: "top_router",
	domain.AccessSortVerdict:   "severity",
	domain.AccessSortLastSeen:  "last_seen",
}

var sortDirections = map[domain.SortOrder]string{
	domain.SortAsc:  "ASC",
	domain.SortDesc: "DESC",
}

func periodArgs(from, to time.Time) []any {
	f, t := from.UTC().Format(dayLayout), to.UTC().Format(dayLayout)
	return []any{f, t, f, t}
}

// ListAccess returns one page of IPs aggregated over q's period and the number of IPs matching q.
func (r *SQLiteRepository) ListAccess(q domain.AccessQuery) ([]domain.IPAccessSummary, int, error) {
	col, ok := accessSortColumns[q.Sort]
	if !ok {
		return nil, 0, fmt.Errorf("%w: sort %q", domain.ErrInvalidAccessQuery, q.Sort)
	}
	dir, ok := sortDirections[q.Order]
	if !ok {
		return nil, 0, fmt.Errorf("%w: order %q", domain.ErrInvalidAccessQuery, q.Order)
	}
	if _, ok := domain.ParseAIBotFilter(string(q.AIBot)); q.AIBot != "" && !ok {
		return nil, 0, fmt.Errorf("%w: AI bot %q", domain.ErrInvalidAccessQuery, q.AIBot)
	}
	if err := validateAccessPaging(q); err != nil {
		return nil, 0, err
	}

	filterArgs := append(periodArgs(q.From, q.To), q.Country, q.Country, string(q.Verdict), string(q.Verdict))
	filterSQL := accessFilterSQL
	if q.AIBot != "" {
		names := q.AIBot.Names()
		filterSQL += " AND ip IN (SELECT ip FROM ai_bot_visits WHERE day BETWEEN ? AND ? AND bot IN (" + placeholders(len(names)) + "))"
		filterArgs = append(filterArgs, q.From.UTC().Format(dayLayout), q.To.UTC().Format(dayLayout))
		for _, n := range names {
			filterArgs = append(filterArgs, n)
		}
	}
	pageSQL := accessSummaryCTE + accessColumnsSQL + filterSQL +
		" ORDER BY " + col + " " + dir + ", ip ASC LIMIT ? OFFSET ?"
	pageArgs := append(append([]any{}, filterArgs...), q.PageSize, (q.Page-1)*q.PageSize)

	r.mu.Lock()
	defer r.mu.Unlock()

	var total int
	if err := r.db.QueryRow(accessSummaryCTE+"SELECT COUNT(*) FROM summary"+filterSQL, filterArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.Query(pageSQL, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []domain.IPAccessSummary{}
	for rows.Next() {
		s, err := scanAccessSummary(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, s)
	}
	return out, total, rows.Err()
}

func validateAccessPaging(q domain.AccessQuery) error {
	switch {
	case q.Page < 1:
		return fmt.Errorf("%w: page %d", domain.ErrInvalidAccessQuery, q.Page)
	case q.PageSize < 1 || q.PageSize > domain.MaxAccessPageSize:
		return fmt.Errorf("%w: page size %d", domain.ErrInvalidAccessQuery, q.PageSize)
	case q.From.After(q.To):
		return fmt.Errorf("%w: from after to", domain.ErrInvalidAccessQuery)
	}
	return nil
}

func scanAccessSummary(rows *sql.Rows) (domain.IPAccessSummary, error) {
	var (
		s                         domain.IPAccessSummary
		lastSeen, verdict, source string
	)
	loc := &s.Location
	if err := rows.Scan(&s.IP, &s.Requests, &s.Count4xx, &s.Count5xx, &lastSeen,
		&loc.CountryCode, &loc.CountryName, &loc.City, &loc.Latitude, &loc.Longitude, &loc.ASN, &loc.ASNOrg,
		&verdict, &source, &s.TopRouter); err != nil {
		return s, err
	}
	// An unknown stored value reads as UNKNOWN.
	s.Classification.Verdict, _ = domain.ParseVerdict(verdict)
	s.Classification.Source = domain.VerdictSource(source)
	var err error
	s.LastSeen, err = time.Parse(lastSeenLayout, lastSeen)
	return s, err
}

// AccessCountries returns the countries of the IPs seen between from and to,
// most IPs first. IPs without a country are left out.
func (r *SQLiteRepository) AccessCountries(from, to time.Time) ([]domain.CountryAccess, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queryCountries("", periodArgs(from, to))
}

// queryCountries groups the summary CTE per country; filter is extra SQL ANDed to the WHERE
// (built only from constants and "?"), args are the CTE period args followed by filter args.
// The caller holds r.mu.
func (r *SQLiteRepository) queryCountries(filter string, args []any) ([]domain.CountryAccess, error) {
	rows, err := r.db.Query(accessSummaryCTE+`
		SELECT country_code, MAX(country_name), COUNT(*), SUM(requests) FROM summary
		WHERE country_code <> ''`+filter+`
		GROUP BY country_code
		ORDER BY COUNT(*) DESC, country_code ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.CountryAccess{}
	for rows.Next() {
		var c domain.CountryAccess
		if err := rows.Scan(&c.CountryCode, &c.CountryName, &c.IPs, &c.Requests); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
