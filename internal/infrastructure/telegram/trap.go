package telegram

import (
	"fmt"
	"strings"

	"github.com/janus-project/janus/domain"
)

// SendTrapAlert warns that somebody followed the instruction of a trap.
func (n *Notifier) SendTrapAlert(v domain.TrapVisit) error { return n.send(formatTrapAlert(v)) }

func formatTrapAlert(v domain.TrapVisit) string {
	var b strings.Builder
	b.WriteString("🪤 *Trap: probable AI agent*\n")
	fmt.Fprintf(&b, "IP: %s\n", escapeMarkdown(v.IP))
	fmt.Fprintf(&b, "Site: %s\n", escapeMarkdown(v.Host+v.Path))
	fmt.Fprintf(&b, "Followed the instruction in %.1f s\n", v.SolveTime.Seconds())
	if v.UserAgent != "" {
		fmt.Fprintf(&b, "User agent: %s\n", escapeMarkdown(v.UserAgent))
	}
	if domain.IsCloudflareIP(v.IP) {
		b.WriteString("This address is Cloudflare's, not the visitor's: do not block it.\n")
	}
	b.WriteString("Not blocked. A curious person can do the same.")
	return b.String()
}
