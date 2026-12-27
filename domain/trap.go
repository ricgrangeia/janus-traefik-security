package domain

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// The trap is a false page whose instruction only somebody who understands the text can
// follow. A plain scanner opens the page; an AI agent, or a curious person, goes further.

const maxTrapPathLen = 100

var trapPathFormat = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+/$`)

// normalizeTrapPath validates the path of a trap and returns it with a slash at both ends.
func normalizeTrapPath(text string) (string, error) {
	text = strings.Trim(strings.TrimSpace(text), "/")
	if text == "" {
		return "", nil
	}
	path := "/" + text + "/"
	if len(path) > maxTrapPathLen || !trapPathFormat.MatchString(path) {
		return "", fmt.Errorf("invalid trap path %q: use something like /backup/", text)
	}
	return path, nil
}

// TrapVisit is what one address did on one trap during one UTC day.
type TrapVisit struct {
	Day       time.Time
	IP        string
	Host      string
	Path      string
	UserAgent string
	Visits    int // times it opened the false page
	LastSeen  time.Time

	SolvedAt  time.Time     // when it first followed the instruction; zero = it did not
	SolveTime time.Duration // from its last view of the page until then
	OpenedBy  string        // another address that used its code: not accused of anything
}

// TrapRepository stores the visits.
type TrapRepository interface {
	// AddTrapVisit counts one view of the page.
	AddTrapVisit(v TrapVisit) error
	// AddTrapSolution stores that v.IP followed the instruction. first is false when it had
	// already done so that day, on any trap.
	AddTrapSolution(v TrapVisit) (first bool, err error)
	// AddTrapSharedCode stores that v.OpenedBy used the code given to v.IP.
	AddTrapSharedCode(v TrapVisit) error
	// TrapVisits returns the visits since from, those that followed the instruction first.
	TrapVisits(from time.Time, limit int) ([]TrapVisit, error)
	PurgeTrapVisits(before time.Time) error
}
