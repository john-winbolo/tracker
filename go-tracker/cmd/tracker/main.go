// SPDX-License-Identifier: GPL-3.0-or-later

// tracker is the WinBolo tracker daemon — Go port of the C tracker.
//
// Listens on:
//
//	:50000/udp  — INFO_PACKET registration, WBKA keepalives, hole-punch,
//	              bot pool registration and sessions
//	:50000/tcp  — full game list (text/MOTD format)
//	:50001/tcp  — interesting-games subset
//	:50005/tcp  — HTTP-ish web view, and the bot pool page at /pool
//
// Wire format on every port matches the C tracker byte-for-byte. The bot
// pool is new and has no C counterpart.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/john-winbolo/tracker/go-tracker/internal/bans"
	"github.com/john-winbolo/tracker/go-tracker/internal/httpsrv"
	"github.com/john-winbolo/tracker/go-tracker/internal/pool"
	"github.com/john-winbolo/tracker/go-tracker/internal/registry"
	"github.com/john-winbolo/tracker/go-tracker/internal/stats"
	"github.com/john-winbolo/tracker/go-tracker/internal/tcp"
	"github.com/john-winbolo/tracker/go-tracker/internal/udp"
)

const (
	defaultUDPAddr         = ":50000"
	defaultTCPAddr         = ":50000"
	defaultInterestingAddr = ":50001"
	defaultHTTPAddr        = ":50005"
	purgeInterval          = 30 * time.Second
	// poolPurgeInterval is short so a pool session ends close to its 60 s
	// limit, and the hosts get the new server list soon after.
	poolPurgeInterval = 5 * time.Second

	// envPoolKeys holds the pool keys as "id=key" entries split by commas.
	// envPoolPageAuth holds the /pool page login as "user:password". Each is
	// read when its flag (-pool-keys, -pool-page-auth) is not given, so a
	// Docker container can be set up without mounting files.
	// envPoolPageAllow holds the addresses that get the /pool page with no
	// login, split by commas. It has no flag.
	envPoolKeys      = "TRACKER_POOL_KEYS"
	envPoolPageAuth  = "TRACKER_POOL_PAGE_AUTH"
	envPoolPageAllow = "TRACKER_POOL_PAGE_ALLOW"
)

// The pool keys and the page login come from a file named by a flag, or from
// an environment variable. Giving both for the same thing is an error, so it
// is never unclear which one is in use. An empty variable is the same as
// none. No error text repeats a key or a password.

// loadPoolKeys reads the pool keys from file (-pool-keys) or from env, the
// text of TRACKER_POOL_KEYS, and says which of the two it used. With neither
// it returns no keys, and the pool is off.
func loadPoolKeys(file, env string) (keys map[byte][]byte, from string, err error) {
	switch {
	case file != "" && env != "":
		return nil, "", errors.New("give the pool keys with -pool-keys or with " + envPoolKeys + ", not both")
	case file != "":
		keys, err = pool.LoadKeys(file)
		return keys, "-pool-keys", err
	case env != "":
		if keys, err = pool.ParseKeysEnv(env); err != nil {
			err = fmt.Errorf("%s: %w", envPoolKeys, err)
		}
		return keys, envPoolKeys, err
	}
	return nil, "", nil
}

// loadPageAuth reads the pool page login from file (-pool-page-auth) or from
// env, the text of TRACKER_POOL_PAGE_AUTH, and says which of the two it
// used. With neither it returns nil, and the page is not served.
func loadPageAuth(file, env string) (auth *httpsrv.PageAuth, from string, err error) {
	switch {
	case file != "" && env != "":
		return nil, "", errors.New("give the pool page login with -pool-page-auth or with " + envPoolPageAuth + ", not both")
	case file != "":
		auth, err = httpsrv.LoadPageAuth(file)
		return auth, "-pool-page-auth", err
	case env != "":
		if auth, err = httpsrv.ParsePageAuth(strings.NewReader(env)); err != nil {
			err = fmt.Errorf("%s: %w", envPoolPageAuth, err)
		}
		return auth, envPoolPageAuth, err
	}
	return nil, "", nil
}

// loadPageAllow reads env, the text of TRACKER_POOL_PAGE_ALLOW. With none it
// returns an empty list, and every address needs the login.
func loadPageAllow(env string) (httpsrv.AllowList, error) {
	if env == "" {
		return nil, nil
	}
	allow, err := httpsrv.ParseAllowList(env)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envPoolPageAllow, err)
	}
	return allow, nil
}

func main() {
	var (
		udpAddr  = flag.String("udp", defaultUDPAddr, "UDP listen address (INFO_PACKET, WBKA, punch)")
		tcpAddr  = flag.String("tcp", defaultTCPAddr, "TCP listen address (game list)")
		intAddr  = flag.String("interesting", defaultInterestingAddr, "TCP listen address (interesting-games subset)")
		httpAddr = flag.String("http", defaultHTTPAddr, "TCP listen address (web view)")
		bansFile = flag.String("bans", "", "Path to a bans file (one substring match per line; missing file is OK)")
		poolKeys = flag.String("pool-keys", "", "Path to the bot pool key file (one \"id key\" pair per line); with none the pool is off")
		poolHost = flag.Int("pool-max-hosts", pool.DefaultMaxHosts, "Most Bot Hosts in the bot pool")
		poolSrv  = flag.Int("pool-max-servers", pool.DefaultMaxServers, "Most servers in the bot pool; the list sent to hosts holds 16")
		pageAuth = flag.String("pool-page-auth", "", "Path to a file with one \"user:password\" line for the /pool page; without it the page is served only to the addresses in "+envPoolPageAllow)
		debug    = flag.Bool("debug", false, "Enable debug logging")
	)
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	bl, err := bans.Load(*bansFile)
	if err != nil {
		logger.Error("loading bans", "path", *bansFile, "err", err)
		os.Exit(1)
	}

	keys, keysFrom, err := loadPoolKeys(*poolKeys, os.Getenv(envPoolKeys))
	if err != nil {
		logger.Error("loading pool keys", "err", err)
		os.Exit(1)
	}
	auth, authFrom, err := loadPageAuth(*pageAuth, os.Getenv(envPoolPageAuth))
	if err != nil {
		logger.Error("loading pool page login", "err", err)
		os.Exit(1)
	}
	allow, err := loadPageAllow(os.Getenv(envPoolPageAllow))
	if err != nil {
		logger.Error("loading the addresses that need no pool page login", "err", err)
		os.Exit(1)
	}
	if *poolHost < 1 || *poolSrv < 1 {
		logger.Error("-pool-max-hosts and -pool-max-servers must be at least 1")
		os.Exit(1)
	}
	pl := pool.New(pool.Config{
		Keys:       keys,
		MaxHosts:   *poolHost,
		MaxServers: *poolSrv,
		Logger:     logger,
	})
	if pl.Enabled() {
		logger.Info("bot pool on", "keys", len(keys), "from", keysFrom, "max_hosts", *poolHost, "max_servers", *poolSrv)
	} else {
		logger.Info("bot pool off (no -pool-keys file and no " + envPoolKeys + ")")
	}
	if auth != nil {
		logger.Info("pool page on", "path", "/pool", "from", authFrom)
	} else if len(allow) > 0 {
		logger.Info("pool page on for the addresses that need no login only (no -pool-page-auth file and no "+envPoolPageAuth+")", "path", "/pool")
	} else {
		logger.Info("pool page off (no -pool-page-auth file and no " + envPoolPageAuth + ")")
	}

	if len(allow) > 0 {
		logger.Info("pool page: no login needed", "addresses", allow.String(), "from", envPoolPageAllow)
	}

	reg := registry.New()
	st := stats.New()

	udpSrv, err := udp.Listen(*udpAddr, reg, bl, st, logger, udp.WithPool(pl))
	if err != nil {
		logger.Error("udp listen", "addr", *udpAddr, "err", err)
		os.Exit(1)
	}
	defer udpSrv.Close()
	logger.Info("listening", "udp", udpSrv.LocalAddr().String())

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var wg sync.WaitGroup
	run := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				logger.Error(name+" exited", "err", err)
				cancel()
			}
		}()
	}

	run("udp", func() error { return udpSrv.Serve(ctx) })
	run("tcp", func() error { return tcp.Serve(ctx, *tcpAddr, reg, st, tcp.FilterAll, logger) })
	run("interesting", func() error { return tcp.Serve(ctx, *intAddr, reg, st, tcp.FilterInteresting, logger) })
	run("http", func() error {
		return httpsrv.Serve(ctx, *httpAddr, reg, st,
			func() int64 { return st.PeakHTTPThreads.Load() },
			func() int64 { return st.PeakUDPThreads.Load() },
			pl, auth, allow, logger)
	})
	run("purge", func() error {
		t := time.NewTicker(purgeInterval)
		defer t.Stop()
		pt := time.NewTicker(poolPurgeInterval)
		defer pt.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case now := <-t.C:
				reg.Purge(now)
			case now := <-pt.C:
				udpSrv.PurgePool(now)
			}
		}
	})

	logger.Info("listening",
		"tcp", *tcpAddr, "interesting", *intAddr, "http", *httpAddr)

	<-ctx.Done()
	logger.Info("shutting down")
	wg.Wait()
}
