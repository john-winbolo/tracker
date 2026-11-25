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
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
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
)

func main() {
	var (
		udpAddr  = flag.String("udp", defaultUDPAddr, "UDP listen address (INFO_PACKET, WBKA, punch)")
		tcpAddr  = flag.String("tcp", defaultTCPAddr, "TCP listen address (game list)")
		intAddr  = flag.String("interesting", defaultInterestingAddr, "TCP listen address (interesting-games subset)")
		httpAddr = flag.String("http", defaultHTTPAddr, "TCP listen address (web view)")
		bansFile = flag.String("bans", "", "Path to a bans file (one substring match per line; missing file is OK)")
		poolKeys = flag.String("pool-keys", "", "Path to the bot pool key file (one \"id key\" pair per line); with none the pool is off")
		poolHost = flag.Int("pool-max-hosts", pool.DefaultMaxHosts, "Most Bot Hosts in the bot pool")
		poolSrv  = flag.Int("pool-max-servers", pool.DefaultMaxServers, "Most servers in the bot pool")
		pageAuth = flag.String("pool-page-auth", "", "Path to a file with one \"user:password\" line for the /pool page; without it the page is not served")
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

	var keys map[byte][]byte
	if *poolKeys != "" {
		keys, err = pool.LoadKeys(*poolKeys)
		if err != nil {
			logger.Error("loading pool keys", "path", *poolKeys, "err", err)
			os.Exit(1)
		}
	}
	if *poolHost < 1 || *poolSrv < 1 {
		logger.Error("-pool-max-hosts and -pool-max-servers must be at least 1")
		os.Exit(1)
	}
	pl := pool.New(pool.Config{
		Keys:       keys,
		MaxHosts:   *poolHost,
		MaxServers: *poolSrv,
		Refused:    func(a netip.Addr) bool { return bl.Exists(a.String()) },
		Logger:     logger,
	})
	if pl.Enabled() {
		logger.Info("bot pool on", "keys", len(keys), "max_hosts", *poolHost, "max_servers", *poolSrv)
	} else {
		logger.Info("bot pool off (no -pool-keys file)")
	}

	var auth *httpsrv.PageAuth
	if *pageAuth != "" {
		auth, err = httpsrv.LoadPageAuth(*pageAuth)
		if err != nil {
			logger.Error("loading pool page auth", "path", *pageAuth, "err", err)
			os.Exit(1)
		}
		logger.Info("pool page on", "path", "/pool")
	} else {
		logger.Info("pool page off (no -pool-page-auth file)")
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
			pl, auth, logger)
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
