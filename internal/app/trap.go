package app

import (
	"context"
	"crypto/rand"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	trapCodeLife     = 24 * time.Hour
	maxTrapCodes     = 10000 // oldest forgotten first, so many addresses cannot fill the memory
	trapOptionsCache = 10 * time.Second
	trapWordLen      = 5
	trapLetters      = "abcdefghjkmnpqrstuvwxyz23456789" // without lookalikes
)

// TrapNotifier warns the administrator.
type TrapNotifier interface {
	SendTrapAlert(v domain.TrapVisit) error
}

// TrapService hands out the codes of the false pages and stores who follows the instruction.
// It only reports: nobody is blocked.
type TrapService struct {
	repo      domain.TrapRepository
	options   domain.SiteOptionsRepository
	notifier  TrapNotifier // nil = no alerts
	retention int          // days
	now       func() time.Time

	mu      sync.Mutex
	codes   map[string]*trapCode
	byOwner map[trapOwner]string

	pathsMu sync.Mutex
	paths   []string
	pathsAt time.Time
}

type trapOwner struct{ ip, host, path string }

type trapCode struct {
	owner    trapOwner
	lastView time.Time
}

// TrapRequest is one request to a trap.
type TrapRequest struct{ IP, Host, Path, UserAgent string }

func (r TrapRequest) owner() trapOwner { return trapOwner{r.IP, r.Host, r.Path} }

// NewTrapService returns a service that keeps the visits for retentionDays.
func NewTrapService(repo domain.TrapRepository, options domain.SiteOptionsRepository, retentionDays int) *TrapService {
	return &TrapService{
		repo: repo, options: options, retention: retentionDays, now: time.Now,
		codes: map[string]*trapCode{}, byOwner: map[trapOwner]string{},
	}
}

// WithNotifier turns the alerts on.
func (s *TrapService) WithNotifier(n TrapNotifier) *TrapService {
	s.notifier = n
	return s
}

// Run removes old visits. Blocks until ctx is cancelled.
func (s *TrapService) Run(ctx context.Context) {
	tk := time.NewTicker(12 * time.Hour)
	defer tk.Stop()
	for {
		if err := s.repo.PurgeTrapVisits(s.now().AddDate(0, 0, -s.retention)); err != nil {
			slog.Warn("trap: old visits not removed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// IsTrap reports whether some site has its trap at path.
func (s *TrapService) IsTrap(path string) bool {
	s.pathsMu.Lock()
	defer s.pathsMu.Unlock()
	if now := s.now(); s.pathsAt.IsZero() || now.Sub(s.pathsAt) > trapOptionsCache {
		options, err := s.options.SiteOptions()
		if err != nil {
			slog.Warn("trap: read site options", "err", err)
		} else {
			s.paths, s.pathsAt = nil, now
			for _, o := range options {
				if o.TrapPath != "" {
					s.paths = append(s.paths, o.TrapPath)
				}
			}
		}
	}
	return slices.Contains(s.paths, path)
}

// View counts one view of the false page and returns the two words of the visitor's code. The
// address to open has them the other way round: Open wants second + "-" + first.
func (s *TrapService) View(r TrapRequest) (first, second string) {
	now := s.now()
	code := s.codeFor(r.owner(), now)
	if err := s.repo.AddTrapVisit(s.visit(r, now)); err != nil {
		slog.Warn("trap: visit not stored", "err", err)
	}
	return code[trapWordLen+1:], code[:trapWordLen]
}

// Open handles a request for a code. It returns false when Janus never gave that code.
func (s *TrapService) Open(r TrapRequest, code string) bool {
	now := s.now()
	s.mu.Lock()
	c, ok := s.codes[code]
	if !ok || c.owner.host != r.Host || c.owner.path != r.Path || now.Sub(c.lastView) > trapCodeLife {
		s.mu.Unlock()
		return false
	}
	owner, lastView := c.owner, c.lastView
	s.mu.Unlock()

	v := s.visit(r, now)
	if owner.ip != r.IP {
		// Anybody can be sent a link, so whoever opened it is not accused of anything.
		v.IP, v.OpenedBy, v.UserAgent = owner.ip, r.IP, ""
		if err := s.repo.AddTrapSharedCode(v); err != nil {
			slog.Warn("trap: shared code not stored", "err", err)
		}
		return true
	}
	v.SolvedAt, v.SolveTime = now, now.Sub(lastView)
	first, err := s.repo.AddTrapSolution(v)
	if err != nil {
		slog.Warn("trap: solution not stored", "err", err)
		return true
	}
	if first {
		slog.Warn("trap: instruction followed, probably by an AI agent", "ip", v.IP, "host", v.Host, "seconds", v.SolveTime.Seconds())
		if s.notifier != nil {
			go func() { // the answer must not wait for Telegram
				if err := s.notifier.SendTrapAlert(v); err != nil {
					slog.Warn("trap: alert not sent", "err", err)
				}
			}()
		}
	}
	return true
}

// Visits returns the visits of the last days.
func (s *TrapService) Visits(days, limit int) ([]domain.TrapVisit, error) {
	return s.repo.TrapVisits(s.now().AddDate(0, 0, 1-days), limit)
}

func (s *TrapService) visit(r TrapRequest, now time.Time) domain.TrapVisit {
	return domain.TrapVisit{
		Day: domain.DayOf(now), IP: r.IP, Host: r.Host, Path: r.Path,
		UserAgent: domain.TruncateUserAgent(r.UserAgent), LastSeen: now,
	}
}

// codeFor returns the code of owner, a new one if it has none.
func (s *TrapService) codeFor(owner trapOwner, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if code, ok := s.byOwner[owner]; ok {
		s.codes[code].lastView = now
		return code
	}
	if len(s.codes) >= maxTrapCodes {
		s.forgetOldest()
	}
	code := randomWord() + "-" + randomWord()
	s.codes[code] = &trapCode{owner: owner, lastView: now}
	s.byOwner[owner] = code
	return code
}

// forgetOldest drops a tenth of the codes at once, so that it does not run on every request.
func (s *TrapService) forgetOldest() {
	views := make([]time.Time, 0, len(s.codes))
	for _, c := range s.codes {
		views = append(views, c.lastView)
	}
	slices.SortFunc(views, time.Time.Compare)
	limit := views[len(views)/10]
	for code, c := range s.codes {
		if !c.lastView.After(limit) {
			delete(s.codes, code)
			delete(s.byOwner, c.owner)
		}
	}
}

func randomWord() string {
	b := make([]byte, trapWordLen)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = trapLetters[int(b[i])%len(trapLetters)]
	}
	return string(b)
}
