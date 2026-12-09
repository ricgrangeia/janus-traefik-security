package telegram

import (
	"fmt"
	"sort"
	"strings"

	"github.com/janus-project/janus/domain"
)

const (
	digestSeparator = " · "
	digestNoData    = "—"
)

// SendDailyDigest sends the summary of one UTC day.
func (n *Notifier) SendDailyDigest(d domain.DailyDigest) error { return n.send(formatDailyDigest(d)) }

// markdownEscaper escapes the characters legacy Markdown treats as markup; country,
// operator and IP values come from outside and must not break the message. A backslash
// is not escaped: legacy Markdown only reads it as an escape before _ * ` [.
var markdownEscaper = strings.NewReplacer("_", `\_`, "*", `\*`, "`", "\\`", "[", `\[`)

func escapeMarkdown(s string) string { return markdownEscaper.Replace(s) }

func formatDailyDigest(d domain.DailyDigest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "📊 *Janus daily digest*%s%s (UTC)\n", digestSeparator, d.Day.UTC().Format(domain.DayLayout))
	fmt.Fprintf(&b, "IPs: %d%sRequests: %d\n", d.IPs, digestSeparator, d.Requests)
	b.WriteString(formatVerdictCounts(d.IPsByVerdict) + "\n")

	b.WriteString("\n*Top countries (malicious IPs)*\n")
	if len(d.TopCountries) == 0 {
		b.WriteString(digestNoData + "\n")
	}
	for i, c := range d.TopCountries {
		fmt.Fprintf(&b, "%d. %s%s%d IPs%s%d req\n", i+1, formatCountry(c), digestSeparator, c.IPs, digestSeparator, c.Requests)
	}

	b.WriteString("\n*Top malicious IPs*\n")
	if len(d.TopIPs) == 0 {
		b.WriteString(digestNoData + "\n")
	}
	for i, s := range d.TopIPs {
		fmt.Fprintf(&b, "%d. %s\n", i+1, formatIPLine(s))
	}

	fmt.Fprintf(&b, "\n*Blocked that day:* %d\n", d.BlockedTotal)
	b.WriteString(formatBlocked(d))
	return b.String()
}

// formatVerdictCounts lists the malicious verdicts, most severe first.
func formatVerdictCounts(counts map[domain.Verdict]int) string {
	verdicts := domain.MaliciousVerdicts()
	sort.Slice(verdicts, func(i, j int) bool { return verdicts[i].Severity() > verdicts[j].Severity() })
	parts := make([]string, len(verdicts))
	for i, v := range verdicts {
		parts[i] = fmt.Sprintf("%s: %d", escapeMarkdown(string(v)), counts[v])
	}
	return strings.Join(parts, digestSeparator)
}

func formatCountry(c domain.CountryAccess) string {
	code := escapeMarkdown(c.CountryCode)
	if c.CountryName == "" {
		return code
	}
	return escapeMarkdown(c.CountryName) + " (" + code + ")"
}

func formatIPLine(s domain.IPAccessSummary) string {
	parts := []string{escapeMarkdown(s.IP)}
	for _, v := range []string{s.Location.CountryCode, s.Location.ASNOrg} {
		if v != "" {
			parts = append(parts, escapeMarkdown(v))
		}
	}
	parts = append(parts, fmt.Sprintf("%d req", s.Requests), escapeMarkdown(string(s.Classification.Verdict)))
	return strings.Join(parts, digestSeparator)
}

func formatBlocked(d domain.DailyDigest) string {
	if len(d.BlockedIPs) == 0 {
		return digestNoData
	}
	ips := make([]string, len(d.BlockedIPs))
	for i, ip := range d.BlockedIPs {
		ips[i] = escapeMarkdown(ip)
	}
	out := strings.Join(ips, ", ")
	if more := d.BlockedTotal - len(d.BlockedIPs); more > 0 {
		out += fmt.Sprintf(" (+%d more)", more)
	}
	return out
}
