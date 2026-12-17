// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"bytes"
	"strings"
	"testing"

	"github.com/john-winbolo/tracker/go-tracker/internal/registry"
	"github.com/john-winbolo/tracker/go-tracker/internal/stats"
)

func TestParseAllowList(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"203.0.113.5", "203.0.113.5"},
		{" 203.0.113.5 , 198.51.100.0/24 ", "203.0.113.5,198.51.100.0/24"},
		{"198.51.100.77/24", "198.51.100.0/24"},
		{"203.0.113.5/32", "203.0.113.5"},
	} {
		l, err := ParseAllowList(c.text)
		if err != nil || l.String() != c.want {
			t.Errorf("%q: %q, %v; want %q", c.text, l, err, c.want)
		}
	}
	for _, text := range []string{
		"", " ", ",", "203.0.113.5,", "203.0.113.5 198.51.100.1", "203.0.113", "203.0.113.5:80",
		"203.0.113.5/33", "0.0.0.0/0", "1.2.3.4/0", "example.org", "::1", "2001:db8::/32", "::ffff:203.0.113.5",
	} {
		if l, err := ParseAllowList(text); err == nil {
			t.Errorf("%q: no error, list %q", text, l)
		}
	}
}

func TestAllowListAllows(t *testing.T) {
	l, err := ParseAllowList("203.0.113.5,198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"203.0.113.5": true, "203.0.113.50": false, "203.0.113.4": false,
		"198.51.100.0": true, "198.51.100.255": true, "198.51.101.0": false,
		"::ffff:203.0.113.5": true, "": false, "x": false,
	} {
		if got := l.Allows(addr); got != want {
			t.Errorf("%q: %v, want %v", addr, got, want)
		}
		if AllowList(nil).Allows(addr) {
			t.Errorf("%q is in an empty list", addr)
		}
	}
}

func TestPoolPageAllowedAddress(t *testing.T) {
	p := poolWithHostAndServer(t)
	allow, err := ParseAllowList("203.0.113.5,198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	const in, inRange, out = "203.0.113.5:4000", "198.51.100.9:4000", "203.0.113.6:4000"
	get := func(addr, path, hdr string, auth *PageAuth) string {
		return string(requestAllow(t, addr, "GET "+path+" HTTP/1.1\r\nHost: t\r\n"+hdr+"\r\n",
			registry.New(), stats.New(), p, auth, allow))
	}
	isPage := func(s string) bool {
		return strings.HasPrefix(s, "HTTP/1.1 200 OK\r\n") && strings.Contains(s, "Server One")
	}
	wrong := authHeader("admin", "wrong") + "\r\n"
	right := authHeader("admin", "s3cret:with:colons") + "\r\n"

	for _, path := range []string{"/pool", "/pool/", "/pool.json"} {
		auth := testAuth(t)
		// An allowed address gets the page whatever it sends, however often,
		// and what it sends is not counted.
		for _, addr := range []string{in, inRange} {
			for i := 0; i < maxLoginTries+2; i++ {
				if s := get(addr, path, wrong, auth); !isPage(s) {
					t.Fatalf("%s from %s, try %d: %q", path, addr, i, s)
				}
			}
			if s := get(addr, path, "", auth); !isPage(s) {
				t.Errorf("%s from %s with no login: %q", path, addr, s)
			}
			// With no login set up the page is still there for it.
			if s := get(addr, path, "", nil); !isPage(s) {
				t.Errorf("%s from %s, tracker with no login: %q", path, addr, s)
			}
		}
		if auth.Failures() != 0 {
			t.Errorf("%s: %d failed logins counted for allowed addresses", path, auth.Failures())
		}
		// Any other address still needs the login. A header that names an
		// allowed address does not help.
		for _, hdr := range []string{"", wrong, "X-Forwarded-For: 203.0.113.5\r\n", "X-Real-IP: 203.0.113.5\r\n"} {
			s := get(out, path, hdr, auth)
			if !strings.HasPrefix(s, "HTTP/1.1 401 ") || strings.Contains(s, "Server One") ||
				!strings.Contains(s, "came from 203.0.113.6.") {
				t.Errorf("%s from %s, header %q: %q", path, out, hdr, s)
			}
		}
		if s := get(out, path, right, auth); !isPage(s) {
			t.Errorf("%s from %s with the login: %q", path, out, s)
		}
		// With no login set up it gets the legacy output.
		st := stats.New()
		st.IncHTTP()
		var want bytes.Buffer
		if err := WriteResponse(&want, registry.New(), st, 3, 4); err != nil {
			t.Fatal(err)
		}
		if s := get(out, path, "", nil); s != want.String() {
			t.Errorf("%s from %s, tracker with no login: %q", path, out, s)
		}
	}
	// Other paths are not changed for an allowed address.
	if s := get(in, "/", "", testAuth(t)); !strings.HasPrefix(s, "HTTP/1.1 200 OK\nContent-Type: text/html\n\n") {
		t.Errorf("/ from %s: %q", in, s)
	}
}
