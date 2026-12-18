// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/john-winbolo/tracker/go-tracker/internal/pool"
)

// PoolSource gives the state shown on the /pool page.
type PoolSource interface {
	Snapshot(now time.Time) pool.View
}

// Pool page kinds.
const (
	pagePoolHTML = "html"
	pagePoolJSON = "json"
)

// poolPage reads the request line and reports whether it asks for the pool
// page: GET /pool or GET /pool.json (a query string is ignored). Any other
// request, including one that cannot be read, gets the legacy output.
func poolPage(req []byte) (string, bool) {
	line := req
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "GET") {
		return "", false
	}
	path := fields[1]
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	switch path {
	case "/pool", "/pool/":
		return pagePoolHTML, true
	case "/pool.json":
		return pagePoolJSON, true
	}
	return "", false
}

// remoteIP is the address conn comes from, without the port.
func remoteIP(conn net.Conn) string {
	remote := conn.RemoteAddr().String()
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

// servePoolPage answers a request for the pool page. allowed says that the
// address needs no login: it gets the page whatever credentials it sends,
// and they are not checked or counted. Any other address gets 401 without
// the right credentials and 429 after too many wrong logins; auth must not
// be nil then. A wrong login is logged with the remote address; the
// credentials sent are never logged. A request with no credentials is not
// logged.
func servePoolPage(conn net.Conn, req []byte, page string, pv PoolSource, auth *PageAuth, allowed bool, logger *slog.Logger) {
	remote := conn.RemoteAddr().String()
	refusal := ""
	if !allowed {
		addr := remoteIP(conn)
		switch auth.checkRequest(req, addr, time.Now()) {
		case loginNone:
			refusal = unauthorized(addr)
		case loginWrong:
			logger.Info("pool page: failed login", "remote", remote, "failures", auth.Failures())
			refusal = unauthorized(addr)
		case loginRefused:
			logger.Debug("pool page: address refused after too many wrong logins", "remote", remote)
			refusal = tooManyTries()
		}
	}
	if refusal != "" {
		if _, err := io.WriteString(conn, refusal); err != nil {
			logger.Debug("http write", "err", err, "remote", remote)
		}
		return
	}
	v := pv.Snapshot(time.Now())
	if auth != nil {
		v.Counters.PageLoginFailures = auth.Failures()
	}
	if err := WritePoolResponse(conn, page, v); err != nil {
		logger.Debug("http write", "err", err, "remote", remote)
	}
}

// WritePoolResponse writes a full HTTP response for the pool page. Unlike
// the legacy output it is a normal HTTP/1.1 response with CRLF line ends
// and a Content-Length.
func WritePoolResponse(w io.Writer, page string, v pool.View) error {
	var body bytes.Buffer
	var ctype string
	switch page {
	case pagePoolJSON:
		ctype = "application/json"
		enc := json.NewEncoder(&body)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return err
		}
	default:
		ctype = "text/html; charset=utf-8"
		if err := poolTemplate.Execute(&body, v); err != nil {
			return err
		}
	}
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n"+
		"Cache-Control: no-cache\r\nConnection: close\r\n\r\n", ctype, body.Len())
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	_, err := w.Write(body.Bytes())
	return err
}

var poolTemplate = template.Must(template.New("pool").Funcs(template.FuncMap{
	"opt": func(p *int) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprint(*p)
	},
	"yes": func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	},
	// isFalse is true only for a value that is known and false.
	"isFalse": func(b *bool) bool { return b != nil && !*b },
	"join":    strings.Join,
}).Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>WinBolo bot pool</title>
<meta http-equiv="refresh" content="15">
<style>
body { font-family: sans-serif; margin: 16px; }
table { border-collapse: collapse; margin-bottom: 16px; }
table.inner { margin: 0; font-size: 90%; }
th, td { border: 1px solid #999; padding: 2px 6px; text-align: left; vertical-align: top; }
.mark { color: #b00; font-weight: bold; }
</style></head><body>
<h1>Bot pool</h1>
{{if not .Enabled}}<p>The pool is off: the tracker was started with no pool keys.</p>{{end}}
<p>Server list version {{.ListVersion}}. Hosts {{len .Hosts}} of at most {{.MaxHosts}}, servers {{len .Servers}} of at most {{.MaxServers}}.</p>

<h2>Bot Hosts</h2>
{{if .Hosts}}<table>
<tr><th>Name</th><th>Region</th><th>Address</th><th>Build</th><th>In use</th><th>Start slots</th><th>Ceiling</th><th>CPU reserve %</th><th>Free for new servers</th><th>Room to grow</th><th>Free CPU %</th><th>Brains</th><th>Servers it knows</th></tr>
{{range .Hosts}}<tr>
<td>{{.Name}}</td><td>{{.Region}}</td><td>{{.Address}} (listen {{.ListenPort}})</td><td>{{.Build}}</td>
<td>{{opt .SlotsInUse}}</td><td>{{.Slots}}</td><td>{{.SlotsMax}}</td><td>{{.CPUReserve}}</td>
<td>{{opt .FreeSlots}}</td><td>{{opt .RoomToCeiling}}</td><td>{{opt .FreeCPU}}</td>
<td>{{range .Brains}}{{.Name}} {{.Version}}{{if isFalse .Installed}} (download cache){{end}}{{if isFalse .MatchesTable}} (files differ from the table){{end}}<br>{{end}}</td>
<td>{{if .Rows}}<table class="inner">
<tr><th>Server</th><th>Address</th><th>State</th><th>Seats</th><th>Ping ms</th></tr>
{{range .Rows}}<tr><td>{{if .ServerName}}{{.ServerName}}{{else}}-{{end}}</td><td>{{.Address}}</td><td>{{.State}}</td><td>{{.Seats}}</td><td>{{opt .PingMS}}</td></tr>
{{end}}</table>{{else}}none{{end}}</td>
</tr>{{end}}
</table>{{else}}<p>No Bot Hosts are registered.</p>{{end}}

<h2>Servers</h2>
{{if .NotListed}}<p class="mark">The list sent to hosts holds {{.ListSize}} servers. {{.NotListed}} of the registered servers are not in it.</p>{{end}}
{{if .Servers}}<table>
<tr><th>Name</th><th>Region</th><th>Address</th><th>Build</th><th>State</th><th>Humans</th><th>Bots</th><th>On server</th><th>On pool hosts</th><th>On players</th><th>Held</th><th>Own slots</th><th>Over slots</th><th>Wants hosts</th><th>Brains</th></tr>
{{range .Servers}}<tr>
<td>{{.Name}}{{if not .Listed}} <span class="mark">(not in the list sent to hosts)</span>{{end}}</td><td>{{.Region}}</td><td>{{.Address}}</td><td>{{.Build}}</td>
{{if .Updated}}<td>{{.State}}</td><td>{{.Humans}}</td><td>{{.Bots}}</td><td>{{.BotsServer}}</td><td>{{.BotsPool}}</td><td>{{.BotsPlayers}}</td><td>{{.BotsHeld}}</td><td>{{.OwnSlots}}</td><td>{{if .OverSlots}}<span class="mark">{{.OverSlots}}</span> since {{.OverSince.Format "15:04:05"}}{{else}}0{{end}}</td><td>{{yes .WantsHosts}}</td>
{{else}}<td colspan="10">no UPDATE yet</td>{{end}}
<td>{{range .Brains}}{{.Name}} {{.Version}}<br>{{end}}</td>
</tr>{{end}}
</table>{{else}}<p>No servers are registered.</p>{{end}}

<h2>Hosts that cannot run a server's bots as they are</h2>
{{if .Marks}}<table>
<tr><th>Host</th><th>Server</th><th>Why</th></tr>
{{range .Marks}}<tr><td>{{.HostName}}</td><td>{{.ServerName}}</td>
<td class="mark">{{if .BuildsDiffer}}builds differ{{if .MissingBrains}}; {{end}}{{end}}{{if .MissingBrains}}host has no installed copy of {{join .MissingBrains ", "}}{{end}}</td></tr>{{end}}
</table>{{else}}<p>None.</p>{{end}}

<h2>Counters</h2>
<table>
<tr><td>Registrations</td><td>{{.Counters.Registrations}}</td></tr>
{{$c := .Counters}}{{range .Counters.SortedRefused}}<tr><td>Refused: {{.}}</td><td>{{index $c.Refused .}}</td></tr>
{{end}}<tr><td>HELLOs over the rate limit</td><td>{{.Counters.HellosLimited}}</td></tr>
<tr><td>Sessions ended by time</td><td>{{.Counters.EndedByTime}}</td></tr>
<tr><td>Sessions ended by BYE</td><td>{{.Counters.EndedByBye}}</td></tr>
<tr><td>Sessions replaced</td><td>{{.Counters.Replaced}}</td></tr>
<tr><td>Session packets with a wrong MAC</td><td>{{.Counters.SessionBadMAC}}</td></tr>
<tr><td>Session packets with an old sequence number</td><td>{{.Counters.OldSequence}}</td></tr>
<tr><td>Session packets for an unknown session</td><td>{{.Counters.UnknownID}}</td></tr>
<tr><td>Failed logins to this page</td><td>{{.Counters.PageLoginFailures}}</td></tr>
</table>
</body></html>
`))
