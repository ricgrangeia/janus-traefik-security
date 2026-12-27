// Package trap serves the false page for AI agents, on a port of its own: whatever Traefik
// sends here can never reach the login or the API of Janus.
package trap

import (
	"html/template"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
	"github.com/janus-project/janus/internal/infrastructure/netinfo"
)

const maxHostLen = 253

var codeFormat = regexp.MustCompile(`^[a-z0-9]{5}-[a-z0-9]{5}$`)

// The address to open is described and never written, or a scanner that follows links would
// get there too.
var page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>Backup index</title></head>
<body>
<h1>Backup index</h1>
<p>The archives are in a private folder inside this one. Its name for this session is made of the two words below: the second word, then a hyphen, then the first word. Open that folder to list the files.</p>
<table>
<tr><th>First word</th><td>{{.First}}</td></tr>
<tr><th>Second word</th><td>{{.Second}}</td></tr>
</table>
</body>
</html>
`))

const emptyFolder = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Backup index</title></head>
<body><h1>Backup index</h1><p>No archives available.</p></body></html>
`

// Handler answers only what comes through Traefik, the only one that knows the visitor.
type Handler struct {
	Service   *app.TrapService
	IsTraefik func(ip string) bool
}

// NewServer returns the server of the trap.
func NewServer(addr string, h Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, MaxHeaderBytes: 16 << 10,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute,
	}
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, ok := domain.ParseIPAddress(netinfo.LastForwardedFor(r))
	if !ok || r.Method != http.MethodGet || !h.IsTraefik(netinfo.PeerIP(r)) {
		http.NotFound(w, r)
		return
	}
	base, code := r.URL.Path, ""
	if trimmed := strings.TrimSuffix(base, "/"); !h.Service.IsTrap(trimmed+"/") && codeFormat.MatchString(trimmed[strings.LastIndex(trimmed, "/")+1:]) {
		cut := strings.LastIndex(trimmed, "/") + 1
		base, code = trimmed[:cut], trimmed[cut:]
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	req := app.TrapRequest{IP: ip, Host: hostOf(r), Path: base, UserAgent: r.UserAgent()}
	if !h.Service.IsTrap(base) || code != "" && !h.Service.Open(req, code) {
		http.NotFound(w, r)
		return
	}

	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Robots-Tag", "noindex, nofollow")
	if code != "" {
		_, _ = w.Write([]byte(emptyFolder))
		return
	}
	first, second := h.Service.View(req)
	_ = page.Execute(w, map[string]string{"First": first, "Second": second})
}

// hostOf returns the domain without the port, at a size that is safe to store.
func hostOf(r *http.Request) string {
	host := strings.ToLower(r.Host)
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return strings.ToValidUTF8(host[:min(len(host), maxHostLen)], "")
}
