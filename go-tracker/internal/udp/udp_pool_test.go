// SPDX-License-Identifier: GPL-3.0-or-later

package udp

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/john-winbolo/tracker/go-tracker/internal/bans"
	"github.com/john-winbolo/tracker/go-tracker/internal/pool"
	"github.com/john-winbolo/tracker/go-tracker/internal/proto"
	"github.com/john-winbolo/tracker/go-tracker/internal/registry"
	"github.com/john-winbolo/tracker/go-tracker/internal/stats"
)

var testPoolKey = []byte("udp-test-pool-key-0123")

// startPoolServer is startServer with a pool that holds testPoolKey (or
// no pool option at all when on is false).
func startPoolServer(t *testing.T, on bool) (*Server, *net.UDPConn) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	var opts []Option
	if on {
		opts = append(opts, WithPool(pool.New(pool.Config{Keys: map[byte][]byte{1: testPoolKey}, Logger: logger})))
	}
	srv, err := Listen("127.0.0.1:0", registry.New(), bans.New(), stats.New(), logger, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { srv.Close() })
	go srv.Serve(ctx)
	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	return srv, cli
}

func roundTrip(t *testing.T, cli *net.UDPConn, b []byte) []byte {
	t.Helper()
	if _, err := cli.Write(b); err != nil {
		t.Fatal(err)
	}
	cli.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("no answer to a %d-byte packet: %v", len(b), err)
	}
	return buf[:n]
}

// hostBodyOfSize makes a host REGISTER body so the whole REGISTER is size
// bytes long.
func hostBodyOfSize(t *testing.T, size int) []byte {
	t.Helper()
	d := pool.HostDetails{InstanceID: [8]byte{byte(size)}, Build: [3]byte{1, 9, 2}}
	want := size - 32 - 16
	// 21 bytes with empty region and name and no brains.
	switch {
	case want-21 <= pool.MaxNameLen:
		d.Name = strings.Repeat("n", want-21)
	default:
		d.Name = strings.Repeat("n", 22)
		d.Brains = []pool.HostBrain{{Name: strings.Repeat("b", want-21-22-10)}}
	}
	body := pool.EncodeHostDetails(d)
	if len(body) != want {
		t.Fatalf("body %d bytes, want %d", len(body), want)
	}
	return body
}

// TestPoolPacketOfLegacyLength sends a REGISTER of exactly 76 and of
// exactly 111 bytes, the two INFO_PACKET lengths. Each must reach the pool
// (and be answered with REGISTERED), not the legacy decoder.
func TestPoolPacketOfLegacyLength(t *testing.T) {
	for _, size := range []int{proto.InfoPacketSize, proto.InfoPacketSizeExtended} {
		srv, cli := startPoolServer(t, true)
		nonce := [8]byte{0xC0, byte(size)}
		ch, err := pool.DecodeChallenge(roundTrip(t, cli, pool.EncodeHello(pool.Hello{
			Version: 1, Role: pool.RoleHost, KeyID: 1, ClientNonce: nonce})))
		if err != nil {
			t.Fatalf("%d: %v", size, err)
		}
		reg := pool.EncodeRegister(pool.Register{Version: 1, Role: pool.RoleHost, KeyID: 1,
			ClientNonce: nonce, TrackerNonce: ch.TrackerNonce, Body: hostBodyOfSize(t, size)}, testPoolKey)
		if len(reg) != size {
			t.Fatalf("REGISTER is %d bytes, want %d", len(reg), size)
		}
		r, err := pool.DecodeRegistered(roundTrip(t, cli, reg), testPoolKey, ch.TrackerNonce)
		if err != nil {
			t.Fatalf("%d-byte REGISTER: %v", size, err)
		}
		local := cli.LocalAddr().(*net.UDPAddr)
		if int(r.Addr.Port()) != local.Port {
			t.Errorf("REGISTERED port %d, want %d", r.Addr.Port(), local.Port)
		}
		time.Sleep(50 * time.Millisecond)
		if srv.reg.Count() != 0 {
			t.Errorf("%d-byte pool packet reached the legacy registry", size)
		}
		if srv.stats.UDP.Load() != 0 {
			t.Errorf("%d-byte pool packet counted as an INFO_PACKET", size)
		}
	}
}

// TestPoolPacketOfLegacyLengthPoolOff checks the same with the pool off:
// the answer is error 6, and the legacy decoder is still not reached.
func TestPoolPacketOfLegacyLengthPoolOff(t *testing.T) {
	srv, cli := startPoolServer(t, false)
	for _, size := range []int{pool.HelloSize, proto.InfoPacketSize, proto.InfoPacketSizeExtended} {
		b := make([]byte, size)
		copy(b, pool.EncodeHello(pool.Hello{Version: 1, Role: pool.RoleHost, KeyID: 1, ClientNonce: [8]byte{7}}))
		e, err := pool.DecodeError(roundTrip(t, cli, b))
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if e.Code != pool.ErrCodeNoPool || e.ID != [8]byte{7} {
			t.Errorf("%d bytes: %+v, want code 6", size, e)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if srv.reg.Count() != 0 {
		t.Error("pool packet reached the legacy registry")
	}
}

// TestLegacyWithPoolOn checks that INFO_PACKET, WBKA and the probe work as
// before while the pool is on.
func TestLegacyWithPoolOn(t *testing.T) {
	srv, cli := startPoolServer(t, true)
	cli.Write(proto.EncodeInfo(proto.InfoPacket{
		VersionMajor: 1, VersionMinor: 1, VersionRevision: 8,
		MapName: "m", ServerPort: 1234, StartTime: 1,
	}))
	if !waitFor(t, time.Second, func() bool { return srv.reg.Count() == 1 }) {
		t.Fatal("INFO_PACKET not registered with the pool on")
	}
	before := srv.reg.Snapshot()[0].LastPacket
	time.Sleep(10 * time.Millisecond)
	cli.Write([]byte{'W', 'B', 'K', 'A'})
	if !waitFor(t, time.Second, func() bool { return srv.reg.Snapshot()[0].LastPacket.After(before) }) {
		t.Error("WBKA did not refresh with the pool on")
	}
	reply := roundTrip(t, cli, []byte{'W', 'B', proto.PunchProbeRequest, 0, 0, 0, 0, 0})
	if len(reply) != 14 || reply[2] != proto.PunchProbeReply {
		t.Errorf("probe reply %x", reply)
	}
}
