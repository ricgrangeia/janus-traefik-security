package domain

// SuspectIP is an address whose recent access-log traffic looks like an attack.
type SuspectIP struct {
	IP        string
	Hits      int
	ErrorRate float64 // 0-1, share of 4xx/5xx
	TopRouter string
}

// SuspectRule holds the minimum evidence needed to treat an IP as a suspect.
type SuspectRule struct {
	MinHits      int
	MinErrorRate float64 // 0-1
}

// Matches reports whether s shows enough evidence.
func (r SuspectRule) Matches(s SuspectIP) bool {
	return s.Hits >= r.MinHits && s.ErrorRate >= r.MinErrorRate
}
