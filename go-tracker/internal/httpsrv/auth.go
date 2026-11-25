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
	"sync/atomic"
)

// PageAuth holds the user name and password for the /pool page, and counts
// failed logins. Only SHA-256 hashes of the two are kept, so a check takes
// the same time whatever the length of what was sent.
type PageAuth struct {
	userHash [sha256.Size]byte
	passHash [sha256.Size]byte
	failures atomic.Uint64
}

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
func (a *PageAuth) Failures() uint64 { return a.failures.Load() }

// checkRequest reads the Authorization header from the request bytes and
// checks it. A request with no header, a scheme other than Basic, or text
// that does not decode counts as a failed login.
func (a *PageAuth) checkRequest(req []byte) bool {
	user, pass, ok := basicAuth(req)
	if ok && a.Check(user, pass) {
		return true
	}
	a.failures.Add(1)
	return false
}

// basicAuth finds the Authorization header (name in any case) in the
// request bytes and decodes its Basic credentials.
func basicAuth(req []byte) (user, pass string, ok bool) {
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
			return "", "", false
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
		if err != nil {
			return "", "", false
		}
		return strings.Cut(string(raw), ":")
	}
	return "", "", false
}

// unauthorized is the response to a request for the pool page without the
// right credentials.
func unauthorized() string {
	const body = "401 Unauthorized: the pool page needs a user name and password.\n"
	return fmt.Sprintf("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"WinBolo bot pool\"\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-cache\r\n"+
		"Connection: close\r\n\r\n%s", len(body), body)
}
