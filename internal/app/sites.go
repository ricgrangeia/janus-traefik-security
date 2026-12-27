package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/atomicfile"
	traefikinfra "github.com/janus-project/janus/internal/infrastructure/traefik"
)

// missingSiteGrace is how long the rules of a stopped application are kept.
const missingSiteGrace = 24 * time.Hour

// ErrUnknownRouter means that Traefik has no such router now.
var ErrUnknownRouter = errors.New("router not found in Traefik")

// TraefikConfigSource is the part of the Traefik API the site rules need.
type TraefikConfigSource interface {
	FetchRawData() (*traefikinfra.RawDataDTO, error)
	FetchEntryPoints() ([]traefikinfra.EntryPointDTO, error)
}

// SiteService keeps the options of each site and writes the Traefik file that enforces them.
// Traefik applies the file on its own, so the rules hold while Janus is down.
type SiteService struct {
	source   TraefikConfigSource
	repo     domain.SiteOptionsRepository
	path     string
	trapURL  string // where Traefik finds the trap; empty = no traps
	interval time.Duration

	mu      sync.Mutex           // one sync at a time
	missing map[string]time.Time // router of a stopped application → when it was first missed
}

// NewSiteService returns a service that writes the rules to path.
func NewSiteService(source TraefikConfigSource, repo domain.SiteOptionsRepository, path string) *SiteService {
	return &SiteService{source: source, repo: repo, path: path, interval: 10 * time.Second, missing: map[string]time.Time{}}
}

// WithTrap lets sites have the trap, which Traefik reaches at url.
func (s *SiteService) WithTrap(url string) *SiteService {
	s.trapURL = url
	return s
}

// Run keeps the file in step with the routers of Traefik. Blocks until ctx is cancelled.
func (s *SiteService) Run(ctx context.Context) {
	tk := time.NewTicker(s.interval)
	defer tk.Stop()
	lastErr := ""
	for {
		// The same error is logged once, not every few seconds.
		msg := ""
		if err := s.Sync(); err != nil {
			msg = err.Error()
			if msg != lastErr {
				slog.Warn("site rules not updated", "err", err)
			}
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// Sync writes the rules file if it differs from what the sites need now. When Traefik cannot
// be read the file stays as it is.
func (s *SiteService) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	options, err := s.repo.SiteOptions()
	if err != nil {
		return fmt.Errorf("read site options: %w", err)
	}
	current, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(options) == 0 && len(current) == 0 {
		return nil // never used
	}
	raw, err := s.source.FetchRawData()
	if err != nil {
		return err
	}
	entryPoints, err := s.source.FetchEntryPoints()
	if err != nil {
		return err
	}

	rules := traefikinfra.BuildSiteRules(raw, entryPoints, options, s.trapURL)
	previous, err := traefikinfra.DecodeSiteRules(current)
	if err != nil && len(current) > 0 {
		slog.Warn("site rules file is damaged and will be replaced", "path", s.path, "err", err)
	}
	s.trackMissing(rules.KeepMissing(previous, raw, options, s.isExpired))

	wanted, err := rules.Encode()
	if err != nil || bytes.Equal(wanted, current) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := atomicfile.Write(s.path, wanted, 0o644); err != nil {
		return err
	}
	slog.Info("site rules written", "path", s.path, "routers", len(rules.Routers))
	return nil
}

func (s *SiteService) isExpired(router string) bool {
	since, ok := s.missing[router]
	return ok && time.Since(since) > missingSiteGrace
}

func (s *SiteService) trackMissing(routers []string) {
	for r := range s.missing {
		if !slices.Contains(routers, r) {
			delete(s.missing, r)
		}
	}
	for _, r := range routers {
		if _, ok := s.missing[r]; !ok {
			s.missing[r] = time.Now()
		}
	}
}

// Decorate fills in the login type of each router of the snapshot.
func (s *SiteService) Decorate(snapshot domain.NetworkSnapshot) domain.NetworkSnapshot {
	options, err := s.repo.SiteOptions()
	if err != nil {
		slog.Warn("read site options", "err", err)
		return snapshot
	}
	logins := map[string]domain.LoginKind{}
	for _, site := range domain.GroupSites(snapshot.Routers) {
		for _, r := range site.Routers {
			logins[r.Name] = options.For(site.Keys).Login
		}
	}
	for i := range snapshot.Routers {
		snapshot.Routers[i].Login = logins[snapshot.Routers[i].Name]
	}
	return snapshot
}

// SiteState is a site with its options and whether Traefik is enforcing them.
type SiteState struct {
	domain.Site
	Options domain.SiteOptions
	Active  bool // false also when there is nothing to enforce

	TrapActive bool // Traefik is serving the trap
	BotsActive bool // Traefik is refusing the chosen AI bots

	Uncovered []string // other routers that may serve its domains without the options
}

// Site returns the site that router belongs to.
func (s *SiteService) Site(router string) (SiteState, error) {
	raw, err := s.source.FetchRawData()
	if err != nil {
		return SiteState{}, err
	}
	options, err := s.repo.SiteOptions()
	if err != nil {
		return SiteState{}, err
	}
	routers := traefikinfra.ToSnapshot(raw, nil, true).Routers
	for _, site := range domain.GroupSites(routers) {
		if slices.ContainsFunc(site.Routers, func(r domain.Router) bool { return r.Name == router }) {
			o := options.For(site.Keys)
			return SiteState{
				Site: site, Options: o, Active: enforced(site, o), TrapActive: trapInForce(raw, site, o), BotsActive: botBlockInForce(raw, site, o),
				Uncovered: site.Uncovered(routers),
			}, nil
		}
	}
	return SiteState{}, ErrUnknownRouter
}

func trapInForce(raw *traefikinfra.RawDataDTO, site domain.Site, o domain.SiteOptions) bool {
	return o.TrapPath != "" && slices.ContainsFunc(site.Routers, func(r domain.Router) bool {
		return traefikinfra.TrapInForce(raw, r.Name, o.TrapPath)
	})
}

// botBlockInForce reports whether every router of the site refuses the AI bots of o.
func botBlockInForce(raw *traefikinfra.RawDataDTO, site domain.Site, o domain.SiteOptions) bool {
	return len(o.BlockBots) > 0 && !slices.ContainsFunc(site.Routers, func(r domain.Router) bool {
		return !r.IsRedirect && r.Status != "disabled" && !traefikinfra.BotBlockInForce(raw, r.Name, o.BlockBots)
	})
}

// enforced reports whether every router of the site has the rules of o in force.
func enforced(site domain.Site, o domain.SiteOptions) bool {
	if !o.HasRules() {
		return false
	}
	for _, r := range site.Routers {
		if r.IsRedirect || r.Status == "disabled" {
			continue
		}
		for _, name := range traefikinfra.ManagedNames(o) {
			if !slices.Contains(r.ManagedMiddlewares, name+"@file") {
				return false
			}
		}
	}
	return true
}

// Save stores the options of the site that router belongs to and updates the rules file.
// The options are kept even when the file cannot be written: syncErr says why, and Run retries.
func (s *SiteService) Save(router string, o domain.SiteOptions) (syncErr, err error) {
	site, err := s.Site(router)
	if err != nil {
		return nil, err
	}
	if err := s.repo.SaveSiteOptions(site.Keys, o); err != nil {
		return nil, err
	}
	return s.Sync(), nil
}
