// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// remoteConn is a connection that says it comes from addr.
type remoteConn struct {
	net.Conn
	addr net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.addr }

// request runs one request through handleConn and returns every byte the
// server wrote.
func request(t *testing.T, req string, reg *registry.Registry, st *stats.Counters, pv PoolSource, auth *PageAuth) []byte {
	t.Helper()
	return requestFrom(t, "192.0.2.200:5000", req, reg, st, pv, auth)
}

// requestFrom is request from the remote address addr.
func requestFrom(t *testing.T, addr, req string, reg *registry.Registry, st *stats.Counters, pv PoolSource, auth *PageAuth) []byte {
	t.Helper()
	return requestAllow(t, addr, req, reg, st, pv, auth, nil)
}

// requestAllow is requestFrom with a list of addresses that need no login.
func requestAllow(t *testing.T, addr, req string, reg *registry.Registry, st *stats.Counters, pv PoolSource, auth *PageAuth, allow AllowList) []byte {
	t.Helper()
	pipe, cli := net.Pipe()
	srv := remoteConn{pipe, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
	done := make(chan struct{})
	go func() {
		handleConn(srv, reg, st, func() int64 { return 3 }, func() int64 { return 4 }, pv, auth, allow, slog.Default())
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
		InstanceID: [8]byte{1}, Build: [3]byte{1, 9, 2}, Slots: 3, SlotsMax: 8, Region: "eu", Name: "<host & co>",
		Brains: []pool.HostBrain{{Name: "GoalHunter", Version: 1, Flags: pool.BrainFlagInstalled}},
	}))
	sid, skey := register("192.0.2.2:27500", pool.RoleServer, pool.EncodeServerDetails(pool.ServerDetails{
		InstanceID: [8]byte{2}, Build: [3]byte{1, 9, 2}, GamePort: 27500, Name: "Server One",
	}))
	p.Handle(pool.EncodeSession(pool.SessionPacket{Op: pool.OpUpdate, Version: 1, SessionID: hid, Seq: 1,
		Body: pool.EncodeHostUpdate(pool.HostUpdate{FreeSlots: 2, SlotsInUse: 1, FreeCPU: 255, Rows: []pool.HostRow{
			{Family: 4, Addr: [4]byte{192, 0, 2, 2}, Port: 27500, State: pool.RowAnnouncing, PingMS: pool.PingUnknown},
		}})}, hkey[:]), netip.MustParseAddrPort("192.0.2.1:1000"), now)
	p.Handle(pool.EncodeSession(pool.SessionPacket{Op: pool.OpUpdate, Version: 1, SessionID: sid, Seq: 1,
		Body: pool.EncodeServerUpdate(pool.ServerUpdate{State: pool.StateRunning, Humans: 2, Bots: 3, BotsLocal: 3, OwnSlots: 1, WantsHosts: true,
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
	// Each request counts itself before its answer is written, so every
	// answer to a first request says 1.
	st := stats.New()
	st.IncHTTP()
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
			got := request(t, req, reg, stats.New(), c.pv, c.auth)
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
			if got := request(t, req, reg, stats.New(), p, nil); !bytes.Equal(got, want.Bytes()) {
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
	client := 0
	for _, path := range []string{"/pool", "/pool/", "/pool.json"} {
		for _, hdr := range []string{
			"", // not counted as a failed login
			authHeader("admin", "wrong") + "\r\n",
			authHeader("other", "s3cret:with:colons") + "\r\n",
			authHeader("admin", "s3cret") + "\r\n", // the password cut at its first ':'
			authHeader("admin", "s3cret:with:colons!") + "\r\n",
			"Authorization: Bearer abc\r\n",
			"Authorization: Basic !!!\r\n",
		} {
			req := "GET " + path + " HTTP/1.1\r\nHost: t\r\n" + hdr + "\r\n"
			client++ // one address each, so none is refused for too many tries
			out := string(requestFrom(t, fmt.Sprintf("192.0.2.%d:5000", client), req, registry.New(), stats.New(), p, auth))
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
	if n := auth.Failures(); n != 18 {
		t.Errorf("failures = %d, want 18", n)
	}
	// The right credentials, with the header name in lower case.
	out := string(request(t, "GET /pool.json HTTP/1.1\r\nauthorization: basic "+
		base64.StdEncoding.EncodeToString([]byte("admin:s3cret:with:colons"))+"\r\n\r\n", registry.New(), stats.New(), p, auth))
	if !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") || !strings.Contains(out, `"page_login_failures": 18`) {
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
		*h.FreeSlots != 2 || h.Ceiling != 8 || h.FreeCPU != nil || len(h.Rows) != 1 || h.Rows[0].ServerName != "Server One" ||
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
		"<tr><td>Server One</td><td>192.0.2.2:27500</td><td>announcing</td><td>0</td><td>-</td></tr>",
		"<td>&lt;host &amp; co&gt;</td><td>eu</td>", // a region as given
		"<td>Server One</td><td>-</td>",             // no region: a dash
		"<td>2</td><td>8</td><td>0</td><td>-</td>",  // free, ceiling, CPU reserve, CPU free now
		"host has no installed copy of Roost 0000000000000002",
		"<td><span class=\"mark\">2</span> since ", // bots over the slots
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

// TestLoginAttemptsPerAddress checks the limit on wrong logins through the
// whole request path, and that it never changes the legacy output.
func TestLoginAttemptsPerAddress(t *testing.T) {
	p := poolWithHostAndServer(t)
	auth := testAuth(t)
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)

	get := func(addr, path, hdr string) string {
		t.Helper()
		req := "GET " + path + " HTTP/1.1\r\n" + hdr + "\r\n"
		return string(requestFrom(t, addr, req, registry.New(), stats.New(), p, auth))
	}
	status := func(out string) string { return strings.Split(out, " ")[1] }
	good := authHeader("admin", "s3cret:with:colons") + "\r\n"
	bad := authHeader("admin", "wrong") + "\r\n"
	legacy := get("192.0.2.9:1", "/", "")

	// No header, many times: 401, not counted, not logged, never refused.
	for i := 0; i < 20; i++ {
		if s := status(get("192.0.2.1:1000", "/pool", "")); s != "401" {
			t.Fatalf("no header, request %d: %s", i, s)
		}
	}
	if auth.Failures() != 0 || log.Len() != 0 {
		t.Errorf("requests with no header: %d failures, log %q", auth.Failures(), log.String())
	}

	// Four wrong passwords, then the right one, starts the count again.
	for i := 0; i < 4; i++ {
		get("192.0.2.1:1000", "/pool", bad)
	}
	if s := status(get("192.0.2.1:1000", "/pool", good)); s != "200" {
		t.Errorf("right password after 4 wrong ones: %s", s)
	}
	// Five wrong ones from any ports of the address, then it is refused.
	for i := 0; i < 5; i++ {
		if s := status(get(fmt.Sprintf("192.0.2.1:%d", 2000+i), "/pool.json", bad)); s != "401" {
			t.Errorf("wrong password %d: %s", i+1, s)
		}
	}
	for _, hdr := range []string{good, bad, ""} {
		for _, path := range []string{"/pool", "/pool/", "/pool.json"} {
			out := get("192.0.2.1:3000", path, hdr)
			head, body, _ := strings.Cut(out, "\r\n\r\n")
			if status(out) != "429" || !strings.Contains(head, "\r\nRetry-After: 60\r\n") ||
				!strings.Contains(head, "\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n") ||
				strings.Contains(out, "Server One") {
				t.Errorf("refused address, %s %q: %q", path, hdr, out)
			}
		}
	}
	if n := auth.Failures(); n != 9 {
		t.Errorf("failures = %d, want 9", n)
	}
	if n := strings.Count(log.String(), "failed login"); n != 9 {
		t.Errorf("%d failed logins logged, want 9", n)
	}
	if strings.Contains(log.String(), "wrong\"") || strings.Contains(log.String(), "s3cret") {
		t.Errorf("a password in the log: %s", log.String())
	}

	// The refused address gets the legacy output, byte for byte, whatever
	// header it sends; another address can log in.
	for _, path := range []string{"/", "/index.html", "/poolx"} {
		for _, hdr := range []string{"", bad, good} {
			if out := get("192.0.2.1:4000", path, hdr); out != legacy {
				t.Errorf("legacy output to the refused address for %s: %q", path, out)
			}
		}
	}
	if s := status(get("192.0.2.2:1000", "/pool", good)); s != "200" {
		t.Errorf("another address: %s", s)
	}
}

func TestLoginRefusalEnds(t *testing.T) {
	auth := testAuth(t)
	good := []byte("GET /pool HTTP/1.1\r\n" + authHeader("admin", "s3cret:with:colons") + "\r\n\r\n")
	bad := []byte("GET /pool HTTP/1.1\r\n" + authHeader("admin", "wrong") + "\r\n\r\n")
	now := time.Unix(1764115200, 0)
	for i := 0; i < 5; i++ {
		if r := auth.checkRequest(bad, "a", now); r != loginWrong {
			t.Fatalf("try %d: %v", i, r)
		}
	}
	// Trying while refused does not make the time longer.
	if r := auth.checkRequest(good, "a", now.Add(59*time.Second)); r != loginRefused {
		t.Errorf("after 59 s: %v, want refused", r)
	}
	if r := auth.checkRequest(good, "a", now.Add(60*time.Second)); r != loginOK {
		t.Errorf("after 60 s: %v, want OK", r)
	}
	// Wrong logins are forgotten after a minute.
	for i := 0; i < 4; i++ {
		auth.checkRequest(bad, "b", now)
	}
	later := now.Add(time.Minute)
	for i := 0; i < 5; i++ {
		if r := auth.checkRequest(bad, "b", later); r != loginWrong {
			t.Errorf("try %d a minute later: %v", i, r)
		}
	}
	if r := auth.checkRequest(good, "b", later); r != loginRefused {
		t.Errorf("after 5 more: %v, want refused", r)
	}
}

func TestLoginTableIsBounded(t *testing.T) {
	auth := testAuth(t)
	bad := []byte("GET /pool HTTP/1.1\r\n" + authHeader("admin", "wrong") + "\r\n\r\n")
	now := time.Unix(1764115200, 0)
	for i := 0; i < maxLoginAddrs+50; i++ {
		auth.checkRequest(bad, fmt.Sprint("addr", i), now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(auth.tries) != maxLoginAddrs {
		t.Errorf("table holds %d addresses, want %d", len(auth.tries), maxLoginAddrs)
	}
	// The oldest ones went.
	if _, ok := auth.tries["addr49"]; ok {
		t.Error("addr49 still in the table")
	}
	if _, ok := auth.tries["addr50"]; !ok {
		t.Error("addr50 not in the table")
	}
	// Entries that ran out go together when room is needed.
	auth.checkRequest(bad, "new", now.Add(time.Hour))
	if len(auth.tries) != 1 {
		t.Errorf("table holds %d addresses after an hour, want 1", len(auth.tries))
	}
}

// TestHTTPCounterCountsLegacyOnly checks the number the legacy output shows.
func TestHTTPCounterCountsLegacyOnly(t *testing.T) {
	p := poolWithHostAndServer(t)
	auth := testAuth(t)
	st := stats.New()
	good := authHeader("admin", "s3cret:with:colons") + "\r\n"
	for _, req := range []string{
		"GET /pool HTTP/1.1\r\n" + good + "\r\n",
		"GET /pool.json HTTP/1.1\r\n" + good + "\r\n",
		"GET /pool HTTP/1.1\r\n\r\n",
	} {
		request(t, req, registry.New(), st, p, auth)
	}
	if n := st.HTTP.Load(); n != 0 {
		t.Errorf("pool page requests counted: %d", n)
	}
	for i := 1; i <= 3; i++ {
		out := string(request(t, "GET / HTTP/1.1\r\n\r\n", registry.New(), st, p, auth))
		if want := fmt.Sprintf("Number of Tracker Web Requests: %d<BR>", i); !strings.Contains(out, want) {
			t.Errorf("legacy request %d: output lacks %q", i, want)
		}
	}
	// With no page login /pool is a legacy request.
	request(t, "GET /pool HTTP/1.1\r\n\r\n", registry.New(), st, p, nil)
	if n := st.HTTP.Load(); n != 4 {
		t.Errorf("count %d, want 4", n)
	}
}

func TestPoolHTMLBrainsAndList(t *testing.T) {
	yes, no := true, false
	v := pool.View{
		Enabled: true, ListSize: 16, NotListed: 1,
		Hosts: []pool.HostView{{Name: "h", Brains: []pool.BrainView{
			{Name: "plain", Version: "1", Installed: &yes},
			{Name: "cached", Version: "2", Installed: &no},
			{Name: "same", Version: "3", Installed: &yes, MatchesTable: &yes},
			{Name: "changed", Version: "4", Installed: &yes, MatchesTable: &no},
		}}},
		Servers: []pool.ServerView{{Name: "in", Listed: true}, {Name: "out"}},
	}
	var b bytes.Buffer
	if err := WritePoolResponse(&b, pagePoolHTML, v); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"plain 1<br>cached 2 (download cache)<br>same 3<br>changed 4 (files differ from the table)<br>",
		"The list sent to hosts holds 16 servers. 1 of the registered servers are not in it.",
		"<td>in</td>",
		`<td>out <span class="mark">(not in the list sent to hosts)</span></td>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q\n%s", want, out)
		}
	}
}
