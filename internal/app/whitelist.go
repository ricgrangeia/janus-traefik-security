package app

import (
	"encoding/json"
	"os"
	"sort"
	"sync"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/atomicfile"
)

// WhitelistService persists trusted IPs that the threat-intel AI should classify
// as LEGITIMATE regardless of traffic pattern.
type WhitelistService struct {
	path   string
	saveMu sync.Mutex // keeps an older list from replacing a newer one on disk
	mu     sync.RWMutex
	ips    map[string]struct{}

	onChange func()
}

// NewWhitelistService loads the whitelist from path (creates empty if missing).
func NewWhitelistService(path string) *WhitelistService {
	s := &WhitelistService{path: path, ips: make(map[string]struct{})}
	_ = s.load()
	return s
}

// WithChangeListener registers fn to run after an IP is added or removed.
func (s *WhitelistService) WithChangeListener(fn func()) *WhitelistService {
	s.onChange = fn
	return s
}

func (s *WhitelistService) notify() {
	if s.onChange != nil {
		s.onChange()
	}
}

func (s *WhitelistService) Add(ip string) error {
	s.mu.Lock()
	s.ips[domain.NormalizeIP(ip)] = struct{}{}
	s.mu.Unlock()
	defer s.notify()
	return s.save()
}

func (s *WhitelistService) Remove(ip string) error {
	s.mu.Lock()
	delete(s.ips, domain.NormalizeIP(ip))
	s.mu.Unlock()
	defer s.notify()
	return s.save()
}

func (s *WhitelistService) Contains(ip string) bool {
	s.mu.RLock()
	_, ok := s.ips[domain.NormalizeIP(ip)]
	s.mu.RUnlock()
	return ok
}

func (s *WhitelistService) List() []string {
	s.mu.RLock()
	out := make([]string, 0, len(s.ips))
	for ip := range s.ips {
		out = append(out, ip)
	}
	s.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (s *WhitelistService) load() error {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var ips []string
	if err := json.Unmarshal(data, &ips); err != nil {
		return err
	}
	s.mu.Lock()
	for _, ip := range ips {
		s.ips[domain.NormalizeIP(ip)] = struct{}{}
	}
	s.mu.Unlock()
	return nil
}

func (s *WhitelistService) save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	list := s.List()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.path, data, 0o644)
}
