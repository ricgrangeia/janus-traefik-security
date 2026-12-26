// Package pulse watches the error rate of each service through Traefik's metrics.
package pulse

import (
	"strconv"
	"strings"
)

const defaultAlertThreshold = 0.10 // 10 % error rate triggers an alert

// parseServices reads the raw Prometheus text returned by Traefik's /metrics endpoint
// and adds up the request counters of each service.
func parseServices(metricsText string) map[string]counters {
	agg := map[string]counters{}
	for _, line := range strings.Split(metricsText, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "traefik_service_requests_total{") {
			continue
		}
		svc, code, value, ok := parseRequestsLine(line)
		if !ok {
			continue
		}
		c := agg[svc]
		c.total += value
		switch {
		case code >= 400 && code < 500:
			c.c4xx += value
		case code >= 500:
			c.c5xx += value
		}
		agg[svc] = c
	}
	return agg
}

func parseRequestsLine(line string) (service string, code int, value float64, ok bool) {
	braceEnd := strings.Index(line, "}")
	if braceEnd < 0 {
		return
	}
	labelsStr := line[strings.Index(line, "{")+1 : braceEnd]
	valueStr := strings.TrimSpace(line[braceEnd+1:])

	if sp := strings.IndexByte(valueStr, ' '); sp >= 0 {
		valueStr = valueStr[:sp]
	}

	v, err := strconv.ParseFloat(valueStr, 64)
	if err != nil {
		return
	}

	labels := parseLabels(labelsStr)
	svc, hasSvc := labels["service"]
	codeStr, hasCode := labels["code"]
	if !hasSvc || !hasCode {
		return
	}

	c, err := strconv.Atoi(codeStr)
	if err != nil {
		return
	}

	return svc, c, v, true
}

func parseLabels(s string) map[string]string {
	result := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		eq := strings.IndexByte(pair, '=')
		if eq < 0 {
			continue
		}
		result[pair[:eq]] = strings.Trim(pair[eq+1:], `"`)
	}
	return result
}
