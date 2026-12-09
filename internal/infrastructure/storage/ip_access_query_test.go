package storage

import (
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var (
	locPT = domain.IPLocation{CountryCode: "PT", CountryName: "Portugal", City: "Lisbon", ASN: 3243, ASNOrg: "MEO"}
	locRU = domain.IPLocation{CountryCode: "RU", CountryName: "Russia", City: "Moscow", ASN: 12389, ASNOrg: "Rostelecom"}
	locES = domain.IPLocation{CountryCode: "ES", CountryName: "Spain", City: "Madrid"}
)

func daysBefore(n int) time.Time { return testDay.AddDate(0, 0, -n) }

func classified(rec domain.IPDailyAccess, v domain.Verdict, src domain.VerdictSource) domain.IPDailyAccess {
	rec.Classification = domain.Classification{Verdict: v, Source: src}
	return rec
}

// accessQuery is a valid query over [from, to] sorted by requests, busiest first.
func accessQuery(from, to time.Time) domain.AccessQuery {
	return domain.AccessQuery{
		From: from, To: to,
		Sort: domain.AccessSortRequests, Order: domain.SortDesc,
		Page: 1, PageSize: domain.DefaultAccessPageSize,
	}
}

func mustList(t *testing.T, r *SQLiteRepository, q domain.AccessQuery) ([]domain.IPAccessSummary, int) {
	t.Helper()
	items, total, err := r.ListAccess(q)
	if err != nil {
		t.Fatalf("ListAccess(%+v): %v", q, err)
	}
	return items, total
}

func ips(items []domain.IPAccessSummary) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.IP
	}
	return out
}

func assertIPs(t *testing.T, label string, items []domain.IPAccessSummary, want ...string) {
	t.Helper()
	got := ips(items)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: IPs = %v, want %v", label, got, want)
	}
}

func seedMultiDayIP(t *testing.T, r *SQLiteRepository) {
	t.Helper()
	mustUpsert(t, r,
		// Outside [D-2, D]: must never count.
		classified(record(daysBefore(3), "9.9.9.9", 1000, 0, 1000, 0, map[string]int{"z": 1000}, daysBefore(3).Add(time.Hour), locES),
			domain.VerdictHostile, domain.VerdictSourceRules),
		classified(record(daysBefore(2), "9.9.9.9", 10, 5, 5, 0, map[string]int{"x": 10}, daysBefore(2).Add(time.Hour), locRU),
			domain.VerdictHostile, domain.VerdictSourceRules),
		classified(record(daysBefore(1), "9.9.9.9", 20, 20, 0, 0, map[string]int{"y": 8}, daysBefore(1).Add(23*time.Hour), domain.IPLocation{}),
			domain.VerdictHostile, domain.VerdictSourceAI),
		// last_seen earlier than D-1's on purpose: the period keeps the maximum, not the latest row.
		classified(record(testDay, "9.9.9.9", 30, 20, 10, 0, map[string]int{"y": 8}, daysBefore(1).Add(time.Hour), locPT),
			domain.VerdictUnknown, domain.VerdictSourceRules),
	)
}

func TestListAccessAggregatesSeveralDays(t *testing.T) {
	r, _ := newTestRepo(t)
	seedMultiDayIP(t, r)

	items, total := mustList(t, r, accessQuery(daysBefore(2), testDay))
	if total != 1 || len(items) != 1 {
		t.Fatalf("total = %d, items = %d, want 1 and 1", total, len(items))
	}
	got := items[0]
	if got.Requests != 60 || got.Count4xx != 15 || got.Count5xx != 0 {
		t.Errorf("totals = %d/%d/%d, want 60/15/0", got.Requests, got.Count4xx, got.Count5xx)
	}
	if got.ErrorRate() != 0.25 {
		t.Errorf("ErrorRate = %v, want 0.25", got.ErrorRate())
	}
	if want := daysBefore(1).Add(23 * time.Hour); !got.LastSeen.Equal(want) {
		t.Errorf("LastSeen = %v, want %v", got.LastSeen, want)
	}
	if got.Location != locPT {
		t.Errorf("Location = %+v, want the most recent day's %+v", got.Location, locPT)
	}
	want := domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceAI}
	if got.Classification != want {
		t.Errorf("Classification = %+v, want %+v", got.Classification, want)
	}
	if got.TopRouter != "y" {
		t.Errorf("TopRouter = %q, want y (16 requests over the period beat x's 10)", got.TopRouter)
	}
}

func TestListAccessSingleDayOnlyReadsThatDay(t *testing.T) {
	r, _ := newTestRepo(t)
	seedMultiDayIP(t, r)

	items, _ := mustList(t, r, accessQuery(testDay, testDay))
	if len(items) != 1 {
		t.Fatalf("items = %d, want 1", len(items))
	}
	got := items[0]
	if got.Requests != 30 || got.TopRouter != "y" || got.Classification.Verdict != domain.VerdictUnknown {
		t.Errorf("got %+v, want only day D (30 requests, router y, UNKNOWN)", got)
	}
}

func TestListAccessFilters(t *testing.T) {
	r, _ := newTestRepo(t)
	ts := testDay.Add(time.Hour)
	mustUpsert(t, r,
		classified(record(testDay, "1.1.1.1", 5, 5, 0, 0, nil, ts, locPT), domain.VerdictSuspicious, domain.VerdictSourceRules),
		classified(record(testDay, "2.2.2.2", 4, 4, 0, 0, nil, ts, locPT), domain.VerdictUnknown, domain.VerdictSourceRules),
		classified(record(testDay, "3.3.3.3", 3, 3, 0, 0, nil, ts, locRU), domain.VerdictSuspicious, domain.VerdictSourceRules),
		classified(record(daysBefore(1), "4.4.4.4", 1, 1, 0, 0, nil, ts, locPT), domain.VerdictSuspicious, domain.VerdictSourceRules),
		classified(record(testDay, "4.4.4.4", 1, 1, 0, 0, nil, ts, locPT), domain.VerdictHostile, domain.VerdictSourceAI),
	)
	base := accessQuery(daysBefore(1), testDay)

	cases := []struct {
		label   string
		country string
		verdict domain.Verdict
		want    []string
	}{
		{"country PT", "PT", "", []string{"1.1.1.1", "2.2.2.2", "4.4.4.4"}},
		// 4.4.4.4 is HOSTILE over the period, so it is not SUSPICIOUS.
		{"verdict SUSPICIOUS", "", domain.VerdictSuspicious, []string{"1.1.1.1", "3.3.3.3"}},
		{"PT and SUSPICIOUS", "PT", domain.VerdictSuspicious, []string{"1.1.1.1"}},
		{"country without IPs", "ES", "", nil},
	}
	for _, c := range cases {
		q := base
		q.Country, q.Verdict = c.country, c.verdict
		items, total := mustList(t, r, q)
		assertIPs(t, c.label, items, c.want...)
		if total != len(c.want) {
			t.Errorf("%s: total = %d, want %d", c.label, total, len(c.want))
		}
	}
}

func TestListAccessSorts(t *testing.T) {
	r, _ := newTestRepo(t)
	at := func(h int) time.Time { return testDay.Add(time.Duration(h) * time.Hour) }
	mustUpsert(t, r,
		classified(record(testDay, "10.0.0.1", 50, 50, 0, 0, nil, at(9), locPT), domain.VerdictUnknown, domain.VerdictSourceRules),
		classified(record(testDay, "10.0.0.2", 10, 1, 9, 0, nil, at(5), locPT), domain.VerdictHostile, domain.VerdictSourceAI),
		classified(record(testDay, "10.0.0.3", 30, 27, 0, 3, nil, at(3), locPT), domain.VerdictLegitimate, domain.VerdictSourceRules),
		classified(record(testDay, "10.0.0.4", 30, 15, 15, 0, nil, at(2), locPT), domain.VerdictSuspicious, domain.VerdictSourceRules),
	)

	cases := []struct {
		sort  domain.AccessSortField
		order domain.SortOrder
		want  []string
	}{
		// 10.0.0.3 and 10.0.0.4 tie on requests: IP ascending in both directions.
		{domain.AccessSortRequests, domain.SortDesc, []string{"10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.2"}},
		{domain.AccessSortRequests, domain.SortAsc, []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.1"}},
		{domain.AccessSortErrorRate, domain.SortDesc, []string{"10.0.0.2", "10.0.0.4", "10.0.0.3", "10.0.0.1"}},
		// By severity; alphabetically it would be UNKNOWN, SUSPICIOUS, LEGITIMATE, HOSTILE.
		{domain.AccessSortVerdict, domain.SortDesc, []string{"10.0.0.2", "10.0.0.4", "10.0.0.3", "10.0.0.1"}},
		{domain.AccessSortLastSeen, domain.SortDesc, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}},
	}
	for _, c := range cases {
		q := accessQuery(testDay, testDay)
		q.Sort, q.Order = c.sort, c.order
		items, _ := mustList(t, r, q)
		assertIPs(t, string(c.sort)+" "+string(c.order), items, c.want...)
	}
}

func TestListAccessPages(t *testing.T) {
	r, _ := newTestRepo(t)
	ts := testDay.Add(time.Hour)
	mustUpsert(t, r,
		record(testDay, "1.0.0.1", 50, 50, 0, 0, nil, ts, locPT),
		record(testDay, "1.0.0.2", 40, 40, 0, 0, nil, ts, locPT),
		record(testDay, "1.0.0.3", 30, 30, 0, 0, nil, ts, locPT),
		record(testDay, "1.0.0.4", 20, 20, 0, 0, nil, ts, locPT),
		record(testDay, "1.0.0.5", 10, 10, 0, 0, nil, ts, locPT),
	)

	cases := []struct {
		page int
		want []string
	}{
		{2, []string{"1.0.0.3", "1.0.0.4"}},
		{3, []string{"1.0.0.5"}},
		{4, nil},
	}
	for _, c := range cases {
		q := accessQuery(testDay, testDay)
		q.Page, q.PageSize = c.page, 2
		items, total := mustList(t, r, q)
		assertIPs(t, "page "+strconv.Itoa(c.page), items, c.want...)
		if total != 5 {
			t.Errorf("page %d: total = %d, want 5", c.page, total)
		}
	}
}

func TestListAccessRejectsInvalidQuery(t *testing.T) {
	r, _ := newTestRepo(t)
	mustUpsert(t, r, record(testDay, "1.2.3.4", 1, 1, 0, 0, nil, testDay.Add(time.Hour), locPT))

	cases := map[string]func(q *domain.AccessQuery){
		"sort injection": func(q *domain.AccessQuery) { q.Sort = "requests; DROP TABLE ip_daily_access" },
		"order":          func(q *domain.AccessQuery) { q.Order = "sideways" },
		"page 0":         func(q *domain.AccessQuery) { q.Page = 0 },
		"page size 0":    func(q *domain.AccessQuery) { q.PageSize = 0 },
		"page size 201":  func(q *domain.AccessQuery) { q.PageSize = domain.MaxAccessPageSize + 1 },
		"from after to":  func(q *domain.AccessQuery) { q.From = testDay.AddDate(0, 0, 1) },
	}
	for label, mutate := range cases {
		q := accessQuery(testDay, testDay)
		mutate(&q)
		if _, _, err := r.ListAccess(q); !errors.Is(err, domain.ErrInvalidAccessQuery) {
			t.Errorf("%s: err = %v, want ErrInvalidAccessQuery", label, err)
		}
	}
	if rows := mustDaily(t, r, testDay); len(rows) != 1 {
		t.Errorf("DailyAccess after invalid queries = %d rows, want 1", len(rows))
	}
}

func TestAccessCountries(t *testing.T) {
	r, _ := newTestRepo(t)
	ts := testDay.Add(time.Hour)
	mustUpsert(t, r,
		record(testDay, "1.1.1.1", 5, 5, 0, 0, nil, ts, locPT),
		record(daysBefore(1), "2.2.2.2", 7, 7, 0, 0, nil, ts, locPT),
		record(testDay, "3.3.3.3", 3, 3, 0, 0, nil, ts, locRU),
		record(testDay, "4.4.4.4", 9, 9, 0, 0, nil, ts, domain.IPLocation{}),
		record(daysBefore(5), "5.5.5.5", 1, 1, 0, 0, nil, ts, locES),
	)

	got, err := r.AccessCountries(daysBefore(1), testDay)
	if err != nil {
		t.Fatalf("AccessCountries: %v", err)
	}
	want := []domain.CountryAccess{
		{CountryCode: "PT", CountryName: "Portugal", IPs: 2, Requests: 12},
		{CountryCode: "RU", CountryName: "Russia", IPs: 1, Requests: 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("AccessCountries = %+v, want %+v", got, want)
	}
}
