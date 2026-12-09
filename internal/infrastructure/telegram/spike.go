package telegram

import (
	"fmt"
	"strings"

	"github.com/janus-project/janus/domain"
)

// spikeHourLayout is the "HH:MM" start of the spike hour.
const spikeHourLayout = "15:04"

// SendSpikeAlert sends one traffic spike alert.
func (n *Notifier) SendSpikeAlert(a domain.SpikeAlert) error { return n.send(formatSpikeAlert(a)) }

func formatSpikeAlert(a domain.SpikeAlert) string {
	var b strings.Builder
	b.WriteString("📈 *Traffic spike*\n")
	b.WriteString(formatSpikeOrigin(a) + "\n")
	fmt.Fprintf(&b, "Requests since %s UTC: %d\n", a.Hour.UTC().Format(spikeHourLayout), a.Requests)
	fmt.Fprintf(&b, "Same hour, %d-day average: %.1f", domain.SpikeBaselineDays, a.Baseline)
	return b.String()
}

// formatSpikeOrigin is "Country: Russia (RU)" or "Operator: Rostelecom (AS12389)"; without a label only the key.
func formatSpikeOrigin(a domain.SpikeAlert) string {
	var name, key string
	switch a.Dimension {
	case domain.TrafficDimensionASN:
		name, key = "Operator", "AS"+escapeMarkdown(a.Key)
	case domain.TrafficDimensionCountry:
		name, key = "Country", escapeMarkdown(a.Key)
	default:
		name, key = escapeMarkdown(string(a.Dimension)), escapeMarkdown(a.Key)
	}
	if a.Label == "" {
		return name + ": " + key
	}
	return name + ": " + escapeMarkdown(a.Label) + " (" + key + ")"
}
