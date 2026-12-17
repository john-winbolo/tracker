// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	testKey  = "main-test-pool-key-0123"
	testPass = "main-test-password"

	// envRunMain makes the test binary run the tracker's main with its
	// arguments, so the tests can start the real program.
	envRunMain = "TRACKER_TEST_RUN_MAIN"
)

func TestMain(m *testing.M) {
	if os.Getenv(envRunMain) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPoolKeys(t *testing.T) {
	file := writeFile(t, "keys", "1 "+testKey+"\n")
	badFile := writeFile(t, "bad", "1 short\n")
	cases := []struct {
		name, file, env string
		from            string // "" with err false: the pool is off
		err             bool
	}{
		{name: "neither"},
		{name: "file", file: file, from: "-pool-keys"},
		{name: "environment", env: "1=" + testKey, from: envPoolKeys},
		{name: "both", file: file, env: "1=" + testKey, err: true},
		{name: "both, bad variable", file: file, env: "x", err: true},
		{name: "missing file", file: file + ".missing", err: true},
		{name: "bad file", file: badFile, err: true},
		{name: "short key", env: "1=short", err: true},
		{name: "blank variable", env: "  ", err: true},
		{name: "no id", env: testKey, err: true},
	}
	for _, c := range cases {
		keys, from, err := loadPoolKeys(c.file, c.env)
		switch {
		case c.err:
			if err == nil {
				t.Errorf("%s: no error", c.name)
			} else if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), "short") {
				t.Errorf("%s: the error repeats a key: %v", c.name, err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case from != c.from:
			t.Errorf("%s: from %q, want %q", c.name, from, c.from)
		case c.from == "" && keys != nil:
			t.Errorf("%s: %d keys", c.name, len(keys))
		case c.from != "" && string(keys[1]) != testKey:
			t.Errorf("%s: key %q", c.name, keys[1])
		}
	}
}

func TestLoadPageAuth(t *testing.T) {
	file := writeFile(t, "auth", "# page\nadmin:"+testPass+"\n")
	empty := writeFile(t, "empty", "")
	cases := []struct {
		name, file, env string
		from            string
		err             bool
	}{
		{name: "neither"},
		{name: "file", file: file, from: "-pool-page-auth"},
		{name: "environment", env: "admin:" + testPass, from: envPoolPageAuth},
		{name: "both", file: file, env: "admin:" + testPass, err: true},
		{name: "missing file", file: file + ".missing", err: true},
		{name: "empty file", file: empty, err: true},
		{name: "no colon", env: testPass, err: true},
		{name: "blank variable", env: " ", err: true},
	}
	for _, c := range cases {
		auth, from, err := loadPageAuth(c.file, c.env)
		switch {
		case c.err:
			if err == nil {
				t.Errorf("%s: no error", c.name)
			} else if strings.Contains(err.Error(), testPass) {
				t.Errorf("%s: the error repeats the password: %v", c.name, err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case from != c.from:
			t.Errorf("%s: from %q, want %q", c.name, from, c.from)
		case c.from == "" && auth != nil:
			t.Errorf("%s: a login", c.name)
		case c.from != "" && !auth.Check("admin", testPass):
			t.Errorf("%s: login not taken", c.name)
		}
	}
}

// trackerCmd is the tracker program on free loopback ports, with only env
// and args given to it.
func trackerCmd(env []string, args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], append([]string{
		"-udp", "127.0.0.1:0", "-tcp", "127.0.0.1:0", "-interesting", "127.0.0.1:0", "-http", "127.0.0.1:0"}, args...)...)
	cmd.Env = append([]string{envRunMain + "=1"}, env...)
	return cmd
}

// TestStartRefused starts the program with settings that must stop it.
func TestStartRefused(t *testing.T) {
	keyFile := writeFile(t, "keys", "1 "+testKey+"\n")
	authFile := writeFile(t, "auth", "admin:"+testPass+"\n")
	keyEnv := envPoolKeys + "=1=" + testKey
	authEnv := envPoolPageAuth + "=admin:" + testPass
	cases := []struct {
		name string
		env  []string
		args []string
		want string // text in the log
	}{
		{"keys twice", []string{keyEnv}, []string{"-pool-keys", keyFile}, "not both"},
		{"login twice", []string{authEnv}, []string{"-pool-page-auth", authFile}, "not both"},
		{"malformed keys", []string{envPoolKeys + "=1=short"}, nil, "got 5"},
		{"malformed login", []string{envPoolPageAuth + "=" + testPass}, nil, "user:password"},
		{"malformed address list", []string{envPoolPageAllow + "=203.0.113.5,example.org"}, nil, "entry 2"},
		{"address list of every address", []string{envPoolPageAllow + "=0.0.0.0/0"}, nil, "every address"},
		{"missing key file", nil, []string{"-pool-keys", keyFile + ".missing"}, "loading pool keys"},
		{"missing login file", nil, []string{"-pool-page-auth", authFile + ".missing"}, "loading pool page login"},
		{"no hosts allowed", nil, []string{"-pool-max-hosts", "0"}, "at least 1"},
	}
	for _, c := range cases {
		cmd := trackerCmd(c.env, c.args...)
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		cmd.Wait()
		stop.Stop()
		if code := cmd.ProcessState.ExitCode(); code != 1 {
			t.Errorf("%s: exit code %d, want 1", c.name, code)
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: output lacks %q: %s", c.name, c.want, out.String())
		}
		if strings.Contains(out.String(), testKey) || strings.Contains(out.String(), testPass) {
			t.Errorf("%s: a key or password in the output: %s", c.name, out.String())
		}
	}
}

// TestStart starts the program with settings it must take, reads its log
// until it listens, and stops it.
func TestStart(t *testing.T) {
	keyFile := writeFile(t, "keys", "1 "+testKey+"\n2 "+testKey+"-two\n")
	authFile := writeFile(t, "auth", "admin:"+testPass+"\n")
	cases := []struct {
		name string
		env  []string
		args []string
		want []string
	}{
		{"nothing set", nil, nil, []string{"bot pool off", "pool page off"}},
		{"empty variables", []string{envPoolKeys + "=", envPoolPageAuth + "=", envPoolPageAllow + "="}, nil, []string{"bot pool off", "pool page off"}},
		{"environment", []string{envPoolKeys + "=1=" + testKey, envPoolPageAuth + "=admin:" + testPass}, nil,
			[]string{"bot pool on", "keys=1", "from=" + envPoolKeys, "pool page on", "from=" + envPoolPageAuth}},
		{"files", nil, []string{"-pool-keys", keyFile, "-pool-page-auth", authFile},
			[]string{"bot pool on", "keys=2", "from=-pool-keys", "pool page on", "from=-pool-page-auth"}},
		{"login and address list", []string{envPoolPageAuth + "=admin:" + testPass, envPoolPageAllow + "=203.0.113.5, 198.51.100.0/24"}, nil,
			[]string{"from=" + envPoolPageAuth, "no login needed", "addresses=203.0.113.5,198.51.100.0/24"}},
		{"address list with no login", []string{envPoolPageAllow + "=203.0.113.5"}, nil,
			[]string{"pool page on for the addresses that need no login only", "addresses=203.0.113.5"}},
		{"an empty variable next to a file", []string{envPoolKeys + "="}, []string{"-pool-keys", keyFile},
			[]string{"bot pool on", "from=-pool-keys", "pool page off"}},
	}
	for _, c := range cases {
		cmd := trackerCmd(c.env, c.args...)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		var out strings.Builder
		for s := bufio.NewScanner(stderr); s.Scan(); {
			out.WriteString(s.Text() + "\n")
			if strings.Contains(s.Text(), "interesting=") { // the last line of the start
				cmd.Process.Signal(syscall.SIGTERM)
			}
		}
		err = cmd.Wait()
		stop.Stop()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: output lacks %q: %s", c.name, w, out.String())
			}
		}
		if strings.Contains(out.String(), testKey) || strings.Contains(out.String(), testPass) {
			t.Errorf("%s: a key or password in the output: %s", c.name, out.String())
		}
	}
}
