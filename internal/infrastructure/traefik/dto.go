// Package traefik contains the infrastructure adapter for Traefik's REST API.
// It owns three concerns: DTOs (this file), the HTTP Client, and the ACL Mapper.
// Nothing in this package is imported by the domain layer.
package traefik

import (
	"encoding/json"
	"strings"

	"github.com/janus-project/janus/domain"
)

// ── API response DTOs ─────────────────────────────────────────────────────
// Field names and JSON tags mirror Traefik's actual API response exactly.
// These structs must never be used outside the infrastructure layer.

// RawDataDTO mirrors Traefik's /api/rawdata response.
type RawDataDTO struct {
	Routers     map[string]RouterDTO     `json:"routers"`
	Services    map[string]ServiceDTO    `json:"services"`
	Middlewares map[string]MiddlewareDTO `json:"middlewares"`
}

// HasBlockRouter reports whether Traefik accepted the router that refuses the blocked IPs.
func (d RawDataDTO) HasBlockRouter() bool {
	for name, r := range d.Routers {
		if domain.IsBlockRouter(name) {
			return r.Status != "disabled"
		}
	}
	return false
}

// RouterDTO represents a single Traefik router as returned by the API.
type RouterDTO struct {
	EntryPoints []string `json:"entryPoints"`
	Middlewares []string `json:"middlewares"`
	Service     string   `json:"service"`
	Rule        string   `json:"rule"`
	RuleSyntax  string   `json:"ruleSyntax"`
	Priority    int64    `json:"priority"`
	TLS         *TLSDTO  `json:"tls"`
	Status      string   `json:"status"`
	Provider    string   `json:"provider"`

	Observability json.RawMessage `json:"observability"`
}

// TLSDTO holds TLS configuration for a router. It is written back exactly as it was read.
type TLSDTO struct {
	CertResolver string `json:"certResolver"`

	raw json.RawMessage
}

func (t *TLSDTO) UnmarshalJSON(data []byte) error {
	type plain TLSDTO
	if err := json.Unmarshal(data, (*plain)(t)); err != nil {
		return err
	}
	t.raw = append(json.RawMessage(nil), data...)
	return nil
}

func (t TLSDTO) MarshalJSON() ([]byte, error) {
	if t.raw == nil {
		return []byte("{}"), nil
	}
	return t.raw, nil
}

// EntryPointDTO mirrors one item of Traefik's /api/entrypoints response.
type EntryPointDTO struct {
	Name string `json:"name"`
	HTTP struct {
		Middlewares []string `json:"middlewares"`
	} `json:"http"`
}

// ServiceDTO represents a Traefik backend service.
type ServiceDTO struct {
	Status       string            `json:"status"`
	ServerStatus map[string]string `json:"serverStatus"`
	Provider     string            `json:"provider"`
}

// MiddlewareDTO represents a Traefik middleware instance.
// Type is lowercase (e.g. "basicauth", "ratelimit").
type MiddlewareDTO struct {
	Type     string `json:"type"`
	Status   string `json:"status"`
	Provider string `json:"provider"`
	Chain    *struct {
		Middlewares []string `json:"middlewares"`
	} `json:"chain"` // set only for type "chain"
}

// middlewareMetaFields are the keys of a middleware object that do not name its type.
var middlewareMetaFields = map[string]bool{
	"type": true, "status": true, "provider": true, "name": true, "usedBy": true, "error": true,
}

// UnmarshalJSON fills Type from the configuration key: /api/rawdata has no "type"
// field, the type is the name of the key that holds the settings
// (e.g. {"basicAuth": {...}, "status": "enabled"}).
func (m *MiddlewareDTO) UnmarshalJSON(data []byte) error {
	type plain MiddlewareDTO
	if err := json.Unmarshal(data, (*plain)(m)); err != nil {
		return err
	}
	if m.Type != "" {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for key := range fields {
		if !middlewareMetaFields[key] {
			m.Type = strings.ToLower(key)
			break // a middleware has exactly one type
		}
	}
	return nil
}

// OverviewDTO mirrors Traefik's /api/overview response.
type OverviewDTO struct {
	HTTP struct {
		Routers     EntitiesStatsDTO `json:"routers"`
		Services    EntitiesStatsDTO `json:"services"`
		Middlewares EntitiesStatsDTO `json:"middlewares"`
	} `json:"http"`
	Features struct {
		AccessLog bool   `json:"accessLog"`
		Metrics   string `json:"metrics"`
	} `json:"features"`
	Providers []string `json:"providers"`
}

// EntitiesStatsDTO holds aggregate counts for a class of Traefik entities.
type EntitiesStatsDTO struct {
	Total    int `json:"total"`
	Warnings int `json:"warnings"`
	Errors   int `json:"errors"`
	Enabled  int `json:"enabled"`
}
