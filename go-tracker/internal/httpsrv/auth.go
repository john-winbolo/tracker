// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Limits on wrong logins to the pool page, by remote address.
const (
	// maxLoginTries wrong logins from one address refuse that address for
	// loginRefuseTime. Wrong logins are forgotten after the same time with
	// no further one.
	maxLoginTries   = 5
	loginRefuseTime = time.Minute
	// maxLoginAddrs bounds the table of addresses. When it is full the
	// address whose last wrong login is the oldest is dropped.
	maxLoginAddrs = 1024
)

// PageAuth holds the user name and password for the /pool page, counts
// failed logins, and refuses an address for a time after too many of them.
// It is used for the pool page only, so a refused address still gets the
// legacy output. Only SHA-256 hashes of the two are kept, so a check takes
// the same time whatever the length of what was sent.
type PageAuth struct {
	userHash [sha256.Size]byte
	passHash [sha256.Size]byte

	mu       sync.Mutex
	failures uint64
	tries    map[string]loginTries // by remote address, without the port
}

// loginTries is the wrong logins from one address.
type loginTries struct {
	count int
	last  time.Time
}

// loginResult is what checkRequest found.
type loginResult int

const (
	loginOK      loginResult = iota
	loginNone                // no Authorization header: the first request of a browser
	loginWrong               // credentials that are wrong or cannot be read
	loginRefused             // too many wrong logins from this address
)

// LoadPageAuth reads an auth file; see ParsePageAuth.
func LoadPageAuth(path string) (*PageAuth, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	a, err := ParsePageAuth(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// ParsePageAuth reads auth file text: one line "user:password". Blank lines
// and lines that start with '#' are skipped. The line is split at its
// first ':', so the password may contain ':'. The user name and the
// password must not be empty, and there must be exactly one such line.
// Spaces at the ends of the line are removed.
func ParsePageAuth(r io.Reader) (*PageAuth, error) {
	var a *PageAuth
	s := bufio.NewScanner(r)
	line := 0
	for s.Scan() {
		line++
		text := strings.TrimSpace(s.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if a != nil {
			return nil, fmt.Errorf("line %d: more than one user:password line", line)
		}
		user, pass, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: want \"user:password\"", line)
		}
		if user == "" || pass == "" {
			return nil, fmt.Errorf("line %d: the user name and the password must not be empty", line)
		}
		a = &PageAuth{userHash: sha256.Sum256([]byte(user)), passHash: sha256.Sum256([]byte(pass))}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("no user:password line in file")
	}
	return a, nil
}

// Check reports whether user and pass match. Both are always compared, so
// the time taken does not show which one was wrong.
func (a *PageAuth) Check(user, pass string) bool {
	u := sha256.Sum256([]byte(user))
	p := sha256.Sum256([]byte(pass))
	ok := subtle.ConstantTimeCompare(u[:], a.userHash[:])
	ok &= subtle.ConstantTimeCompare(p[:], a.passHash[:])
	return ok == 1
}

// Failures returns the number of failed logins since start.
func (a *PageAuth) Failures() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failures
}

// checkRequest reads the Authorization header from the request bytes and
// checks it for the address addr. A scheme other than Basic, or text that
// does not decode, counts as a wrong login. A request with no header does
// not count: every browser sends one before it asks for the password. An
// address that is refused stays refused whatever it sends, and what it
// sends is not counted, so the time does not grow.
//
// The whole check is under one lock, so requests sent at the same time get
// no more tries than requests sent one after another.
func (a *PageAuth) checkRequest(req []byte, addr string, now time.Time) loginResult {
	user, pass, present, ok := basicAuth(req)
	a.mu.Lock()
	defer a.mu.Unlock()

	t, known := a.tries[addr]
	if known && now.Sub(t.last) >= loginRefuseTime {
		delete(a.tries, addr)
		t, known = loginTries{}, false
	}
	switch {
	case t.count >= maxLoginTries:
		return loginRefused
	case !present:
		return loginNone
	case ok && a.Check(user, pass):
		delete(a.tries, addr)
		return loginOK
	}
	a.failures++
	if !known {
		a.makeRoomLocked(now)
	}
	if a.tries == nil {
		a.tries = make(map[string]loginTries)
	}
	a.tries[addr] = loginTries{count: t.count + 1, last: now}
	return loginWrong
}

// makeRoomLocked keeps the table below maxLoginAddrs: it drops the entries
// that have run out, then the oldest one if the table is still full.
func (a *PageAuth) makeRoomLocked(now time.Time) {
	if len(a.tries) < maxLoginAddrs {
		return
	}
	var oldest string
	var oldestAt time.Time
	for addr, t := range a.tries {
		if now.Sub(t.last) >= loginRefuseTime {
			delete(a.tries, addr)
		} else if oldestAt.IsZero() || t.last.Before(oldestAt) {
			oldest, oldestAt = addr, t.last
		}
	}
	if len(a.tries) >= maxLoginAddrs {
		delete(a.tries, oldest)
	}
}

// basicAuth finds the Authorization header (name in any case) in the
// request bytes and decodes its Basic credentials. present is false when
// there is no such header, ok is false when it cannot be read.
func basicAuth(req []byte) (user, pass string, present, ok bool) {
	lines := bytes.Split(req, []byte("\n"))
	for _, l := range lines[1:] {
		l = bytes.TrimRight(l, "\r")
		if len(l) == 0 {
			break // end of headers
		}
		name, value, found := bytes.Cut(l, []byte(":"))
		if !found || !strings.EqualFold(strings.TrimSpace(string(name)), "Authorization") {
			continue
		}
		scheme, cred, found := strings.Cut(strings.TrimSpace(string(value)), " ")
		if !found || !strings.EqualFold(scheme, "Basic") {
			return "", "", true, false
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
		if err != nil {
			return "", "", true, false
		}
		user, pass, ok = strings.Cut(string(raw), ":")
		return user, pass, true, ok
	}
	return "", "", false, false
}

// unauthorized is the response to a request for the pool page without the
// right credentials. It names the address the request came from, so the
// operator can see what to put in the allow list.
func unauthorized(addr string) string {
	body := "401 Unauthorized: the pool page needs a user name and password.\n" +
		"This request came from " + addr + ".\n"
	return fmt.Sprintf("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"WinBolo bot pool\"\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-cache\r\n"+
		"Connection: close\r\n\r\n%s", len(body), body)
}

// tooManyTries is the response to every request for the pool page from an
// address that is refused.
func tooManyTries() string {
	const body = "429 Too Many Requests: too many wrong logins from this address. Try again in a minute.\n"
	return fmt.Sprintf("HTTP/1.1 429 Too Many Requests\r\nRetry-After: %d\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-cache\r\n"+
		"Connection: close\r\n\r\n%s", int(loginRefuseTime/time.Second), len(body), body)
}
