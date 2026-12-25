package domain

import "time"

// ShieldAction is what the Shield did to an IP. Stored as text in the database.
type ShieldAction string

const (
	ShieldActionBlock   ShieldAction = "BLOCK"
	ShieldActionUnblock ShieldAction = "UNBLOCK"
)

// ShieldOrigin is who or what changed a block. The values are also the BlockedEntry.Source JSON values.
type ShieldOrigin string

const (
	ShieldOriginManual   ShieldOrigin = "manual"    // dashboard or API
	ShieldOriginAuto     ShieldOrigin = "auto"      // AI or intel rules auto-block
	ShieldOriginAIReview ShieldOrigin = "ai-review" // unblocked by the ban review; no longer emitted, kept for stored events
	ShieldOriginExpiry   ShieldOrigin = "expiry"    // the block expired
)

// ShieldEvent is one block or unblock of an IP.
type ShieldEvent struct {
	IP          string
	Action      ShieldAction
	Origin      ShieldOrigin
	DurationMin int // blocks only; 0 = permanent
	At          time.Time
}

// IPHistoryMaxShieldEvents is how many Shield events the IP sheet shows.
const IPHistoryMaxShieldEvents = 100

// ShieldEventRepository stores and reads Shield block/unblock events.
type ShieldEventRepository interface {
	AddShieldEvent(e ShieldEvent) error
	// ShieldEvents returns the events of ip at or after from, newest first, at most limit.
	ShieldEvents(ip string, from time.Time, limit int) ([]ShieldEvent, error)
}
