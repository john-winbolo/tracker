// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/john-winbolo/tracker/go-tracker/internal/pool"
	"github.com/john-winbolo/tracker/go-tracker/internal/proto"
	"github.com/john-winbolo/tracker/go-tracker/internal/registry"
	"github.com/john-winbolo/tracker/go-tracker/internal/stats"
)

// request runs one request through handleConn and returns every byte the
// server wrote.
func request(t *testing.T, req string, reg *registry.Registry, st *stats.Counters, pv PoolSource, auth *PageAuth) []byte {
	t.Helper()
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() {
		handleConn(srv, reg, st, func() int64 { return 3 }, func() int64 { return 4 }, pv, auth, slog.Default())
		close(done)
	}()
	if _, err := io.WriteString(cli, req); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(cli)
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
	<-done
	return out
}

var poolKey = []byte("http-test-pool-key-0123")

// poolWithHostAndServer makes a pool with one host and one server, where
// the host lacks a brain the server uses.
func poolWithHostAndServer(t *testing.T) *pool.Pool {
	t.Helper()
	p := pool.New(pool.Config{Keys: map[byte][]byte{1: poolKey}})
	now := time.Now()
	register := func(addr string, role byte, body []byte) (uint64, [32]byte) {
		src := netip.MustParseAddrPort(addr)
		nonce := [8]byte{role, 1}
		out := p.Handle(pool.EncodeHello(pool.Hello{Version: 1, Role: role, KeyID: 1, ClientNonce: nonce}), src, now)
		ch, err := pool.DecodeChallenge(out[0].Data)
		if err != nil {
			t.Fatal(err)
		}
		out = p.Handle(pool.EncodeRegister(pool.Register{Version: 1, Role: role, KeyID: 1, ClientNonce: nonce,
			TrackerNonce: ch.TrackerNonce, Body: body}, poolKey), src, now)
		r, err := pool.DecodeRegistered(out[0].Data, poolKey, ch.TrackerNonce)
		if err != nil {
			t.Fatal(err)
		}
		return r.SessionID, pool.SessionKey(poolKey, nonce, ch.TrackerNonce)
	}
	hid, hkey := register("192.0.2.1:1000", pool.RoleHost, pool.EncodeHostDetails(pool.HostDetails{
		InstanceID: [8]byte{1}, Build: [3]byte{1, 9, 2}, Slots: 3, Region: "eu", Name: "<host & co>",
		Brains: []pool.HostBrain{{Name: "GoalHunter", Version: 1, Flags: pool.BrainFlagMatchesTable}},
	}))
	sid, skey := register("192.0.2.2:27500", pool.RoleServer, pool.EncodeServerDetails(pool.ServerDetails{
		InstanceID: [8]byte{2}, Build: [3]byte{1, 9, 2}, GamePort: 27500, Region: "us", Name: "Server One",
	}))
	p.Handle(pool.EncodeSession(pool.SessionPacket{Op: pool.OpUpdate, Version: 1, SessionID: hid, Seq: 1,
		Body: pool.EncodeHostUpdate(pool.HostUpdate{FreeSlots: 2, SlotsInUse: 1, FreeCPU: 255, Rows: []pool.HostRow{
			{Family: 4, Addr: [4]byte{192, 0, 2, 2}, Port: 27500, State: pool.RowAnnouncing, PingMS: pool.PingUnknown},
		}})}, hkey[:]), netip.MustParseAddrPort("192.0.2.1:1000"), now)
	p.Handle(pool.EncodeSession(pool.SessionPacket{Op: pool.OpUpdate, Version: 1, SessionID: sid, Seq: 1,
		Body: pool.EncodeServerUpdate(pool.ServerUpdate{State: pool.StateRunning, Humans: 2, Bots: 3, WantsHosts: true,
			Brains: []pool.HostBrain{{Name: "GoalHunter", Version: 1}, {Name: "Roost", Version: 2}}})}, skey[:]),
		netip.MustParseAddrPort("192.0.2.2:27500"), now)
	return p
}

// TestLegacyOutputUnchangedWithPoolOn compares the bytes for legacy
// requests with the pool on against WriteResponse, the legacy output.
func TestLegacyOutputUnchangedWithPoolOn(t *testing.T) {
	reg := registry.New()
	reg.Update(registry.Game{
		Key:     registry.Key{IP: [4]byte{10, 0, 0, 1}, Port: 50000, StartTime: 1},
		Address: "host.example", MapName: "everard", Version: "1.18", GameType: proto.GameOpen,
	}, time.Now())
	st := stats.New()
	var want bytes.Buffer
	if err := WriteResponse(&want, reg, st, 3, 4); err != nil {
		t.Fatal(err)
	}
	p := poolWithHostAndServer(t)
	auth := testAuth(t)
	cred := authHeader("admin", "s3cret:with:colons")
	for _, req := range []string{
		"GET / HTTP/1.0\r\n\r\n",
		"GET / HTTP/1.0\r\n" + cred + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: tracker\r\n\r\n",
		"get /index.html HTTP/1.0\n\n",
		"GET /poolx HTTP/1.0\r\n\r\n",
		"GET /pool.jsonx HTTP/1.0\r\n\r\n",
		"POST /pool HTTP/1.0\r\n\r\n",
		"POST /pool HTTP/1.0\r\n" + cred + "\r\n\r\n",
		"\r\n\r\n",
	} {
		for _, c := range []struct {
			pv   PoolSource
			auth *PageAuth
		}{{nil, nil}, {p, nil}, {nil, auth}, {p, auth}} {
			got := request(t, req, reg, st, c.pv, c.auth)
			if !bytes.Equal(got, want.Bytes()) {
				t.Errorf("%q (pool %v, auth %v): output differs from the legacy bytes\ngot:  %q\nwant: %q",
					req, c.pv != nil, c.auth != nil, got, want.Bytes())
			}
		}
	}
	// Without -pool-page-auth the pool page is not served: its paths get
	// the legacy output, with or without credentials.
	for _, path := range []string{"/pool", "/pool/", "/pool.json"} {
		for _, extra := range []string{"", cred + "\r\n"} {
			req := "GET " + path + " HTTP/1.0\r\n" + extra + "\r\n"
			if got := request(t, req, reg, st, p, nil); !bytes.Equal(got, want.Bytes()) {
				t.Errorf("%q with no page password: %q", req, got)
			}
		}
	}
}

// testAuth is a page password whose password contains ':'.
func testAuth(t *testing.T) *PageAuth {
	t.Helper()
	a, err := ParsePageAuth(strings.NewReader("# pool page\n\nadmin:s3cret:with:colons\n"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// authHeader is an Authorization header line, without its line end.
func authHeader(user, pass string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestPoolPageNeedsPassword(t *testing.T) {
	p := poolWithHostAndServer(t)
	auth := testAuth(t)
	for _, path := range []string{"/pool", "/pool/", "/pool.json"} {
		for _, hdr := range []string{
			"",
			authHeader("admin", "wrong") + "\r\n",
			authHeader("other", "s3cret:with:colons") + "\r\n",
			authHeader("admin", "s3cret") + "\r\n", // the password cut at its first ':'
			authHeader("admin", "s3cret:with:colons!") + "\r\n",
			"Authorization: Bearer abc\r\n",
			"Authorization: Basic !!!\r\n",
		} {
			req := "GET " + path + " HTTP/1.1\r\nHost: t\r\n" + hdr + "\r\n"
			out := string(request(t, req, registry.New(), stats.New(), p, auth))
			head, body, _ := strings.Cut(out, "\r\n\r\n")
			if !strings.HasPrefix(head, "HTTP/1.1 401 Unauthorized\r\n") ||
				!strings.Contains(head, "\r\nWWW-Authenticate: Basic realm=\"WinBolo bot pool\"\r\n") ||
				!strings.Contains(head, "\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n") ||
				!strings.Contains(head, "\r\nConnection: close") {
				t.Errorf("%q: %q", req, out)
			}
			if strings.Contains(out, "Server One") {
				t.Errorf("%q: pool data in a 401", req)
			}
		}
	}
	if n := auth.Failures(); n != 21 {
		t.Errorf("failures = %d, want 21", n)
	}
	// The right credentials, with the header name in lower case.
	out := string(request(t, "GET /pool.json HTTP/1.1\r\nauthorization: basic "+
		base64.StdEncoding.EncodeToString([]byte("admin:s3cret:with:colons"))+"\r\n\r\n", registry.New(), stats.New(), p, auth))
	if !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") || !strings.Contains(out, `"page_login_failures": 21`) {
		t.Errorf("lower-case header: %q", out)
	}
}

func TestParsePageAuth(t *testing.T) {
	a, err := ParsePageAuth(strings.NewReader("  admin:pa:ss  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Check("admin", "pa:ss") || a.Check("admin", "pa") || a.Check("admin:pa", "ss") || a.Check("", "") {
		t.Error("check wrong")
	}
	for _, bad := range []string{
		"",
		"# only a comment\n\n",
		"admin\n",
		":password\n",
		"admin:\n",
		"a:b\nc:d\n",
	} {
		if _, err := ParsePageAuth(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if _, err := LoadPageAuth(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file: no error")
	}
	path := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(path, []byte("# page\nadmin:x:y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := LoadPageAuth(path); err != nil || !a.Check("admin", "x:y") {
		t.Errorf("file: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPageAuth(path); err == nil {
		t.Error("empty file: no error")
	}
}

func TestPoolPageRequest(t *testing.T) {
	cases := map[string]string{
		"GET /pool HTTP/1.1\r\n\r\n":              pagePoolHTML,
		"GET /pool/ HTTP/1.1\r\n\r\n":             pagePoolHTML,
		"get /pool?x=1 HTTP/1.0\n\n":              pagePoolHTML,
		"GET /pool.json HTTP/1.1\r\nA: b\r\n\r\n": pagePoolJSON,
	}
	for req, want := range cases {
		if got, ok := poolPage([]byte(req)); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", req, got, ok, want)
		}
	}
	for _, req := range []string{"", "GET", "GET /", "HEAD /pool HTTP/1.1", "GET /Pool HTTP/1.1"} {
		if _, ok := poolPage([]byte(req)); ok {
			t.Errorf("%q taken as the pool page", req)
		}
	}
}

func TestPoolJSON(t *testing.T) {
	p := poolWithHostAndServer(t)
	out := request(t, "GET /pool.json HTTP/1.1\r\n"+authHeader("admin", "s3cret:with:colons")+"\r\n\r\n", registry.New(), stats.New(), p, testAuth(t))
	head, body, ok := strings.Cut(string(out), "\r\n\r\n")
	if !ok || !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n") {
		t.Fatalf("header %q", head)
	}
	var v pool.View
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	if !v.Enabled || len(v.Hosts) != 1 || len(v.Servers) != 1 || v.Counters.Registrations != 2 {
		t.Fatalf("view %+v", v)
	}
	h := v.Hosts[0]
	if h.Name != "<host & co>" || h.Region != "eu" || h.Address != "192.0.2.1:1000" || h.Build != "1.9.2" ||
		*h.FreeSlots != 2 || h.FreeCPU != nil || len(h.Rows) != 1 || h.Rows[0].ServerName != "Server One" ||
		h.Rows[0].State != "announcing" || h.Rows[0].PingMS != nil {
		t.Errorf("host %+v", h)
	}
	s := v.Servers[0]
	if s.Name != "Server One" || s.State != "running" || s.Humans != 2 || s.Bots != 3 || !s.WantsHosts || len(s.Brains) != 2 {
		t.Errorf("server %+v", s)
	}
	if len(v.Marks) != 1 || v.Marks[0].BuildsDiffer || len(v.Marks[0].MissingBrains) != 1 ||
		v.Marks[0].MissingBrains[0] != "Roost 0000000000000002" {
		t.Errorf("marks %+v", v.Marks)
	}
	// Content-Length matches the body.
	if !strings.Contains(head, "Content-Length: "+strconv.Itoa(len(body))) {
		t.Errorf("Content-Length wrong in %q (body %d bytes)", head, len(body))
	}
}

func TestPoolHTML(t *testing.T) {
	p := poolWithHostAndServer(t)
	out := string(request(t, "GET /pool HTTP/1.1\r\n"+authHeader("admin", "s3cret:with:colons")+"\r\n\r\n", registry.New(), stats.New(), p, testAuth(t)))
	for _, want := range []string{
		"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n",
		"&lt;host &amp; co&gt;", // names are escaped
		"Server One",
		"192.0.2.2:27500 (Server One): announcing, seats 0, ping -",
		"host lacks Roost 0000000000000002",
		"<tr><td>Registrations</td><td>2</td></tr>",
		"<tr><td>Failed logins to this page</td><td>0</td></tr>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "<host & co>") {
		t.Error("host name not escaped")
	}

	off := string(request(t, "GET /pool HTTP/1.1\r\n"+authHeader("admin", "s3cret:with:colons")+"\r\n\r\n", registry.New(), stats.New(), pool.New(pool.Config{}), testAuth(t)))
	if !strings.Contains(off, "The pool is off") {
		t.Errorf("pool off page: %s", off)
	}
}
