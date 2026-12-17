// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", p)
	return len(p), nil
}

// countingRand gives session ids 1, 2, 3 and so on.
type countingRand struct {
	mu sync.Mutex
	n  uint64
}

func (r *countingRand) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], r.n)
	return copy(b, v[:]), nil
}

func newTestPool(t *testing.T, mod func(*Config)) *Pool {
	t.Helper()
	cfg := Config{
		Keys:   map[byte][]byte{1: fxPoolKey},
		Secret: fxSecret,
		Rand:   &countingRand{},
		// The fixtures hold list version 2, one above the start.
		ListVersion: 1,
		Logger:      slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if mod != nil {
		mod(&cfg)
	}
	return New(cfg)
}

// client plays a Bot Host or a server against a Pool.
type client struct {
	t       *testing.T
	p       *Pool
	role    byte
	addr    netip.AddrPort
	nonce   [8]byte
	tn      [16]byte
	key     [32]byte
	id      uint64
	seq     uint32
	rxSeq   uint32
	body    []byte
	version uint32 // list version held (hosts)
}

var nonceCounter uint32

func newClient(t *testing.T, p *Pool, role byte, addr string, body []byte) *client {
	nonceCounter++
	var n [8]byte
	binary.BigEndian.PutUint32(n[4:], nonceCounter)
	n[0] = role
	return &client{t: t, p: p, role: role, addr: netip.MustParseAddrPort(addr), nonce: n, body: body}
}

func hostBody(instance byte, name string) []byte {
	d := fxHostDetails
	d.InstanceID = [8]byte{instance}
	d.Name = name
	return EncodeHostDetails(d)
}

func serverBody(instance byte, name string, flags byte) []byte {
	d := fxSrvDetails
	d.InstanceID = [8]byte{0x80, instance}
	d.StartID = [8]byte{0x90, instance}
	d.Name = name
	d.Flags = flags
	return EncodeServerDetails(d)
}

func (c *client) send(b []byte, now time.Time) []Packet {
	return c.p.Handle(b, c.addr, now)
}

// hello sends a HELLO and returns the answers.
func (c *client) hello(now time.Time) []Packet {
	return c.send(EncodeHello(Hello{Version: 1, Role: c.role, KeyID: 1, ClientNonce: c.nonce}), now)
}

func (c *client) registerPacket() []byte {
	return EncodeRegister(Register{Version: 1, Role: c.role, KeyID: 1, ClientNonce: c.nonce,
		TrackerNonce: c.tn, Body: c.body}, fxPoolKey)
}

// register runs HELLO and REGISTER and returns the packets that came after
// REGISTERED.
func (c *client) register(now time.Time) []Packet {
	c.t.Helper()
	out, err := c.tryRegister(now)
	if err != nil {
		c.t.Fatal(err)
	}
	return out
}

// tryRegister is register with an error in place of a failed test, for use
// in a goroutine, where Fatal must not be called.
func (c *client) tryRegister(now time.Time) ([]Packet, error) {
	out := c.hello(now)
	if len(out) != 1 {
		return nil, fmt.Errorf("HELLO: %d answers", len(out))
	}
	ch, err := DecodeChallenge(out[0].Data)
	if err != nil {
		return nil, fmt.Errorf("HELLO answer: %v (%x)", err, out[0].Data)
	}
	c.tn = ch.TrackerNonce
	out = c.send(c.registerPacket(), now)
	if len(out) == 0 {
		return nil, fmt.Errorf("REGISTER: no answer")
	}
	r, err := DecodeRegistered(out[0].Data, fxPoolKey, c.tn)
	if err != nil {
		return nil, fmt.Errorf("REGISTER answer: %v (%x)", err, out[0].Data)
	}
	c.id = r.SessionID
	c.key = SessionKey(fxPoolKey, c.nonce, c.tn)
	c.seq = 0
	c.rxSeq = 0
	return out[1:], nil
}

func (c *client) session(op byte, body []byte, now time.Time) []Packet {
	c.seq++
	return c.send(EncodeSession(SessionPacket{Op: op, Version: 1, SessionID: c.id, Seq: c.seq, Body: body}, c.key[:]), now)
}

func (c *client) hostUpdate(version uint32, free byte, now time.Time) []Packet {
	return c.session(OpUpdate, EncodeHostUpdate(HostUpdate{FreeSlots: free, FreeCPU: 255, ListVersion: version}), now)
}

func (c *client) serverUpdate(wants bool, brains []HostBrain, now time.Time) []Packet {
	return c.session(OpUpdate, EncodeServerUpdate(ServerUpdate{State: StateRunning, WantsHosts: wants, Brains: brains}), now)
}

// read decodes the session packets addressed to c, in order, and checks
// their MACs and sequence numbers.
func (c *client) read(pkts []Packet) []SessionPacket {
	c.t.Helper()
	var got []SessionPacket
	for _, pk := range pkts {
		if pk.Dst != c.addr {
			continue
		}
		if binary.BigEndian.Uint64(pk.Data[4:12]) != c.id {
			continue
		}
		sp, err := DecodeSession(pk.Data, c.key[:])
		if err != nil {
			c.t.Fatalf("packet to %s: %v", c.addr, err)
		}
		if sp.Seq <= c.rxSeq {
			c.t.Fatalf("tracker sequence %d after %d", sp.Seq, c.rxSeq)
		}
		c.rxSeq = sp.Seq
		if sp.Op == OpServers {
			l, err := DecodeServerList(sp.Body)
			if err != nil {
				c.t.Fatal(err)
			}
			c.version = l.Version
		}
		got = append(got, sp)
	}
	return got
}

func ops(sps []SessionPacket) string {
	var s []string
	for _, sp := range sps {
		switch sp.Op {
		case OpUpdateAck:
			s = append(s, "ACK")
		case OpServers:
			s = append(s, "SERVERS")
		default:
			s = append(s, fmt.Sprint(sp.Op))
		}
	}
	return strings.Join(s, ",")
}

func errCode(t *testing.T, pkts []Packet) byte {
	t.Helper()
	if len(pkts) != 1 {
		t.Fatalf("want one ERROR, got %d packets", len(pkts))
	}
	e, err := DecodeError(pkts[0].Data)
	if err != nil {
		t.Fatalf("not an ERROR: %x", pkts[0].Data)
	}
	return e.Code
}

// TestFixtureExchange runs the fixture packets through a Pool and checks
// that it answers with exactly the other fixture packets.
func TestFixtureExchange(t *testing.T) {
	srvID, hostID := u64Bytes(fxSrvID), u64Bytes(fxHostID)
	ids := append(srvID[:], hostID[:]...)
	p := newTestPool(t, func(c *Config) { c.Rand = bytes.NewReader(ids) })
	now := fxTime

	expect := func(in string, src netip.AddrPort, want ...string) {
		t.Helper()
		out := p.Handle(readHex(t, in), src, now)
		if len(out) != len(want) {
			t.Fatalf("%s: %d answers, want %d", in, len(out), len(want))
		}
		for i, w := range want {
			if out[i].Dst != src {
				t.Errorf("%s: answer %d to %s, want %s", in, i, out[i].Dst, src)
			}
			if !bytes.Equal(out[i].Data, readHex(t, w)) {
				t.Errorf("%s: answer %d differs from %s\ngot:  %x\nwant: %x", in, i, w, out[i].Data, readHex(t, w))
			}
		}
	}
	expect("hello_server", fxSrvAddr, "challenge_server")
	expect("register_server", fxSrvAddr, "registered_server")
	expect("hello_host", fxHostAddr, "challenge_host")
	expect("register_host", fxHostAddr, "registered_host", "servers_host")
	expect("update_host", fxHostAddr, "update_ack_host")
	expect("bye_host", fxHostAddr)
	if v := p.Snapshot(now); len(v.Hosts) != 0 || len(v.Servers) != 1 || v.Counters.EndedByBye != 1 {
		t.Errorf("after BYE: %d hosts, %d servers, %d ended by BYE", len(v.Hosts), len(v.Servers), v.Counters.EndedByBye)
	}
	// The host session is gone, so its packets get error 3.
	out := p.Handle(readHex(t, "update_host"), fxHostAddr, now)
	if len(out) != 1 || !bytes.Equal(out[0].Data, readHex(t, "error_session_unknown")) {
		t.Errorf("update after BYE: %x", out)
	}
}

func TestRegisterWrongMAC(t *testing.T) {
	p := newTestPool(t, nil)
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	out := c.hello(fxTime)
	ch, _ := DecodeChallenge(out[0].Data)
	c.tn = ch.TrackerNonce
	pkt := c.registerPacket()
	pkt[len(pkt)-1] ^= 1
	if out := c.send(pkt, fxTime); len(out) != 0 {
		t.Errorf("wrong MAC answered: %x", out)
	}
	// The body changed after the MAC was made.
	pkt = c.registerPacket()
	pkt[40] ^= 1
	if out := c.send(pkt, fxTime); len(out) != 0 {
		t.Errorf("changed body answered")
	}
	// A key the tracker does not hold.
	pkt = EncodeRegister(Register{Version: 1, Role: RoleHost, KeyID: 1, ClientNonce: c.nonce,
		TrackerNonce: c.tn, Body: c.body}, []byte("not-the-pool-key-at-all"))
	if out := c.send(pkt, fxTime); len(out) != 0 {
		t.Errorf("other key answered")
	}
	v := p.Snapshot(fxTime)
	if len(v.Hosts) != 0 || v.Counters.Refused[RefusedBadMAC] != 3 || v.Counters.Registrations != 0 {
		t.Errorf("hosts %d, bad_mac %d, registrations %d", len(v.Hosts), v.Counters.Refused[RefusedBadMAC], v.Counters.Registrations)
	}
}

func TestRegisterOldTrackerNonce(t *testing.T) {
	p := newTestPool(t, nil)
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	ch, _ := DecodeChallenge(c.hello(fxTime)[0].Data)
	c.tn = ch.TrackerNonce

	// Two steps later the nonce is no longer accepted.
	if out := c.send(c.registerPacket(), fxTime.Add(60*time.Second)); len(out) != 0 {
		t.Errorf("old nonce answered")
	}
	if n := p.Snapshot(fxTime).Counters.Refused[RefusedOldNonce]; n != 1 {
		t.Errorf("old_nonce = %d, want 1", n)
	}
	// A nonce made for another address is not accepted either.
	other := *c
	other.addr = netip.MustParseAddrPort("192.0.2.1:1001")
	if out := other.send(c.registerPacket(), fxTime); len(out) != 0 {
		t.Errorf("nonce from another port answered")
	}
	// One step later (the previous step) it still is.
	out := c.send(c.registerPacket(), fxTime.Add(59*time.Second))
	if len(out) != 2 {
		t.Fatalf("previous step: %d answers, want REGISTERED and SERVERS", len(out))
	}
	if _, err := DecodeRegistered(out[0].Data, fxPoolKey, c.tn); err != nil {
		t.Error(err)
	}
}

func TestRegisterSentAgain(t *testing.T) {
	p := newTestPool(t, nil)
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	c.register(fxTime)
	first := c.id
	// The same REGISTER again (a lost REGISTERED) gets the same session.
	out := c.send(c.registerPacket(), fxTime.Add(time.Second))
	if len(out) != 1 {
		t.Fatalf("%d answers", len(out))
	}
	r, err := DecodeRegistered(out[0].Data, fxPoolKey, c.tn)
	if err != nil || r.SessionID != first {
		t.Fatalf("session %x, want %x (%v)", r.SessionID, first, err)
	}
	if v := p.Snapshot(fxTime); len(v.Hosts) != 1 || v.Counters.Registrations != 1 {
		t.Errorf("hosts %d, registrations %d", len(v.Hosts), v.Counters.Registrations)
	}
	// After BYE the REGISTER cannot bring the session back.
	c.session(OpBye, nil, fxTime.Add(2*time.Second))
	if out := c.send(c.registerPacket(), fxTime.Add(3*time.Second)); len(out) != 0 {
		t.Errorf("REGISTER after BYE answered")
	}
	if n := p.Snapshot(fxTime).Counters.Refused[RefusedRepeated]; n != 1 {
		t.Errorf("repeated = %d", n)
	}
}

func TestRepeatedSequenceNumber(t *testing.T) {
	p := newTestPool(t, nil)
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	c.read(c.register(fxTime))

	pkt := EncodeSession(SessionPacket{Op: OpUpdate, Version: 1, SessionID: c.id, Seq: 5,
		Body: EncodeHostUpdate(HostUpdate{FreeSlots: 2, ListVersion: c.version})}, c.key[:])
	if got := ops(c.read(c.send(pkt, fxTime))); got != "ACK" {
		t.Fatalf("first UPDATE: %s", got)
	}
	// The same packet again, and a lower number, are dropped.
	if out := c.send(pkt, fxTime.Add(time.Second)); len(out) != 0 {
		t.Errorf("repeated sequence answered")
	}
	low := EncodeSession(SessionPacket{Op: OpUpdate, Version: 1, SessionID: c.id, Seq: 4,
		Body: EncodeHostUpdate(HostUpdate{FreeSlots: 9, ListVersion: c.version})}, c.key[:])
	if out := c.send(low, fxTime.Add(time.Second)); len(out) != 0 {
		t.Errorf("lower sequence answered")
	}
	// A repeated BYE does not end the session either.
	bye := EncodeSession(SessionPacket{Op: OpBye, Version: 1, SessionID: c.id, Seq: 5}, c.key[:])
	c.send(bye, fxTime.Add(time.Second))
	v := p.Snapshot(fxTime.Add(time.Second))
	if len(v.Hosts) != 1 || *v.Hosts[0].FreeSlots != 2 || v.Counters.OldSequence != 3 {
		t.Errorf("hosts %d, old sequence %d", len(v.Hosts), v.Counters.OldSequence)
	}
	// A wrong MAC is dropped without an answer.
	bad := EncodeSession(SessionPacket{Op: OpUpdate, Version: 1, SessionID: c.id, Seq: 6,
		Body: EncodeHostUpdate(HostUpdate{})}, []byte("wrong key"))
	if out := c.send(bad, fxTime.Add(time.Second)); len(out) != 0 {
		t.Errorf("wrong session MAC answered")
	}
}

func TestSessionRunsOutOfTime(t *testing.T) {
	p := newTestPool(t, nil)
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", 0))
	h.read(h.register(fxTime))
	h.read(s.register(fxTime))
	before := h.version

	// Both sides keep the session alive until 50 s; then the server goes
	// quiet and the host keeps sending.
	at := fxTime.Add(50 * time.Second)
	h.read(h.hostUpdate(h.version, 1, at))
	s.serverUpdate(false, nil, at)

	if out := p.Purge(at.Add(60 * time.Second)); len(out) != 0 {
		t.Errorf("purge at exactly 60 s sent %d packets", len(out))
	}
	h.read(h.hostUpdate(h.version, 1, at.Add(60*time.Second)))
	out := p.Purge(at.Add(61 * time.Second))
	if got := ops(h.read(out)); got != "SERVERS" {
		t.Fatalf("purge after 61 s sent %q to the host, want SERVERS", got)
	}
	if h.version != before+1 {
		t.Errorf("list version %d, want %d", h.version, before+1)
	}
	v := p.Snapshot(at.Add(61 * time.Second))
	if len(v.Servers) != 0 || len(v.Hosts) != 1 || v.Counters.EndedByTime != 1 {
		t.Errorf("servers %d hosts %d ended by time %d", len(v.Servers), len(v.Hosts), v.Counters.EndedByTime)
	}
	// The server's next UPDATE is answered with error 3.
	if code := errCode(t, s.serverUpdate(false, nil, at.Add(62*time.Second))); code != ErrCodeSessionUnknown {
		t.Errorf("code %d, want 3", code)
	}
	// Handle also ends sessions that ran out of time, without a Purge.
	if out := h.hostUpdate(h.version, 1, at.Add(200*time.Second)); errCode(t, out) != ErrCodeSessionUnknown {
		t.Error("host session lived past 60 s")
	}
}

func TestListVersionServerJoinsAndLeaves(t *testing.T) {
	p := newTestPool(t, nil)
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	v0 := h.version
	if v0 == 0 {
		t.Fatal("version 0 after REGISTERED")
	}

	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", ServerFlagCustomCode))
	got := h.read(s.register(fxTime))
	if ops(got) != "SERVERS" || h.version != v0+1 {
		t.Fatalf("server joined: %s, version %d, want SERVERS and %d", ops(got), h.version, v0+1)
	}
	l, _ := DecodeServerList(got[0].Body)
	if len(l.Entries) != 1 || l.Entries[0].Addr != [4]byte{192, 0, 2, 2} || l.Entries[0].GamePort != 27500 ||
		l.Entries[0].Flags != EntryFlagCustomCode || l.Entries[0].StartID != [8]byte{0x90, 1} {
		t.Errorf("entry %+v", l.Entries)
	}

	// A change of the wants-hosts flag raises the version.
	if got := ops(h.read(s.serverUpdate(true, nil, fxTime))); got != "SERVERS" || h.version != v0+2 {
		t.Errorf("wants hosts: %s, version %d", got, h.version)
	}
	// An UPDATE that changes nothing in the list does not.
	if got := ops(h.read(s.serverUpdate(true, nil, fxTime))); got != "" || h.version != v0+2 {
		t.Errorf("same update: %s, version %d", got, h.version)
	}

	if got := ops(h.read(s.session(OpBye, nil, fxTime))); got != "SERVERS" || h.version != v0+3 {
		t.Fatalf("server left: %s, version %d", got, h.version)
	}
	if v := p.Snapshot(fxTime); v.ListVersion != v0+3 || len(v.Servers) != 0 {
		t.Errorf("snapshot version %d servers %d", v.ListVersion, len(v.Servers))
	}
}

func TestServerListOrder(t *testing.T) {
	p := newTestPool(t, nil)
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	var servers []*client
	for i := 0; i < 18; i++ {
		s := newClient(t, p, RoleServer, fmt.Sprintf("192.0.2.%d:2000", 10+i), serverBody(byte(i), fmt.Sprint("s", i), 0))
		h.read(s.register(fxTime))
		servers = append(servers, s)
	}
	// The last one wants hosts, so it comes first.
	got := h.read(servers[17].serverUpdate(true, nil, fxTime))
	l, _ := DecodeServerList(got[len(got)-1].Body)
	if len(l.Entries) != 16 {
		t.Fatalf("%d entries, want 16", len(l.Entries))
	}
	if l.Entries[0].Addr != [4]byte{192, 0, 2, 27} || l.Entries[0].Flags != EntryFlagWantsHosts {
		t.Errorf("first entry %+v", l.Entries[0])
	}
	for i := 1; i < 16; i++ {
		if l.Entries[i].Addr != [4]byte{192, 0, 2, byte(10 + i - 1)} {
			t.Errorf("entry %d is %v", i, l.Entries[i].Addr)
		}
	}
}

func TestServersSentAgainAfterOldVersion(t *testing.T) {
	p := newTestPool(t, nil)
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", 0))
	s.register(fxTime) // the host loses this SERVERS packet
	current := p.Snapshot(fxTime).ListVersion

	// The host names the version it still holds and is sent the list.
	got := h.read(h.hostUpdate(current-1, 3, fxTime.Add(time.Second)))
	if ops(got) != "ACK,SERVERS" {
		t.Fatalf("old version: %s, want ACK,SERVERS", ops(got))
	}
	a, _ := DecodeUpdateAck(got[0].Body)
	if a.ListVersion != current || a.Hosts != 1 || a.Servers != 1 || a.FreeSlots != 3 {
		t.Errorf("ack %+v", a)
	}
	l, _ := DecodeServerList(got[1].Body)
	if l.Version != current || len(l.Entries) != 1 {
		t.Errorf("list %+v", l)
	}
	// With the current version only the ACK comes.
	if got := ops(h.read(h.hostUpdate(current, 3, fxTime.Add(2*time.Second)))); got != "ACK" {
		t.Errorf("current version: %s, want ACK", got)
	}
	// Version 0 (none) is sent the list too.
	if got := ops(h.read(h.hostUpdate(0, 3, fxTime.Add(3*time.Second)))); got != "ACK,SERVERS" {
		t.Errorf("version 0: %s", got)
	}
}

func TestPoolOff(t *testing.T) {
	p := newTestPool(t, func(c *Config) { c.Keys = nil })
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	out := c.hello(fxTime)
	if code := errCode(t, out); code != ErrCodeNoPool {
		t.Errorf("HELLO: code %d, want 6", code)
	}
	if e, _ := DecodeError(out[0].Data); e.ID != c.nonce || e.Highest != 1 {
		t.Errorf("error %+v", e)
	}
	if code := errCode(t, c.send(c.registerPacket(), fxTime)); code != ErrCodeNoPool {
		t.Errorf("REGISTER: code %d, want 6", code)
	}
	if code := errCode(t, c.session(OpUpdate, nil, fxTime)); code != ErrCodeNoPool {
		t.Errorf("UPDATE: code %d, want 6", code)
	}
}

func TestHelloErrors(t *testing.T) {
	p := newTestPool(t, nil)
	n := [8]byte{1}
	src := netip.MustParseAddrPort("192.0.2.1:1000")
	if code := errCode(t, p.Handle(EncodeHello(Hello{Version: 2, Role: 1, KeyID: 1, ClientNonce: n}), src, fxTime)); code != ErrCodeVersion {
		t.Errorf("version 2: code %d", code)
	}
	if code := errCode(t, p.Handle(EncodeHello(Hello{Version: 1, Role: 1, KeyID: 9, ClientNonce: n}), src, fxTime)); code != ErrCodeKeyID {
		t.Errorf("key id 9: code %d", code)
	}
	if out := p.Handle(EncodeHello(Hello{Version: 1, Role: 3, KeyID: 1, ClientNonce: n}), src, fxTime); len(out) != 0 {
		t.Errorf("role 3 answered")
	}
	// A HELLO longer than 32 bytes is taken.
	long := append(EncodeHello(Hello{Version: 1, Role: 1, KeyID: 1, ClientNonce: n}), make([]byte, 40)...)
	if out := p.Handle(long, netip.MustParseAddrPort("192.0.2.5:1000"), fxTime); len(out) != 1 || out[0].Data[2] != OpChallenge {
		t.Errorf("long HELLO: %x", out)
	}
	// A short one is not.
	if out := p.Handle(EncodeHello(Hello{Version: 1, Role: 1, KeyID: 1})[:31], netip.MustParseAddrPort("192.0.2.6:1000"), fxTime); len(out) != 0 {
		t.Errorf("short HELLO answered")
	}
}

func TestHelloRateLimit(t *testing.T) {
	p := newTestPool(t, nil)
	hello := EncodeHello(Hello{Version: 1, Role: 1, KeyID: 1})
	for i := 0; i < 16; i++ {
		// Different ports of one address share the limit.
		src := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.1:%d", 1000+i))
		if out := p.Handle(hello, src, fxTime.Add(time.Duration(i)*500*time.Millisecond)); len(out) != 1 {
			t.Fatalf("HELLO %d not answered", i)
		}
	}
	src := netip.MustParseAddrPort("192.0.2.1:2000")
	if out := p.Handle(hello, src, fxTime.Add(9*time.Second)); len(out) != 0 {
		t.Error("HELLO 17 in 10 s answered")
	}
	if out := p.Handle(hello, netip.MustParseAddrPort("192.0.2.2:2000"), fxTime.Add(9*time.Second)); len(out) != 1 {
		t.Error("another address was limited")
	}
	// 10 s after the first, one more is answered.
	if out := p.Handle(hello, src, fxTime.Add(10*time.Second)); len(out) != 1 {
		t.Error("HELLO after the window not answered")
	}
	if n := p.Snapshot(fxTime).Counters.HellosLimited; n != 1 {
		t.Errorf("limited = %d", n)
	}
}

func TestCapsAndReplacement(t *testing.T) {
	p := newTestPool(t, func(c *Config) { c.MaxHosts = 1; c.MaxServers = 1 })
	h1 := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h1"))
	h1.read(h1.register(fxTime))

	// A second host is refused with error 4.
	h2 := newClient(t, p, RoleHost, "192.0.2.2:1000", hostBody(2, "h2"))
	ch, _ := DecodeChallenge(h2.hello(fxTime)[0].Data)
	h2.tn = ch.TrackerNonce
	out := h2.send(h2.registerPacket(), fxTime)
	if code := errCode(t, out); code != ErrCodePoolFull {
		t.Errorf("second host: code %d, want 4", code)
	}
	if e, _ := DecodeError(out[0].Data); e.ID != h2.nonce {
		t.Errorf("error id %x, want the client nonce", e.ID)
	}

	// The first host registers again with the same instance id from a new
	// port: it replaces its old session and is not refused by the cap.
	again := newClient(t, p, RoleHost, "192.0.2.1:1001", hostBody(1, "h1 renamed"))
	if got := ops(again.read(again.register(fxTime.Add(time.Second)))); got != "SERVERS" {
		t.Errorf("replacement: %s", got)
	}
	if again.id == h1.id {
		t.Error("replacement kept the session id")
	}
	if code := errCode(t, h1.hostUpdate(0, 0, fxTime.Add(2*time.Second))); code != ErrCodeSessionUnknown {
		t.Errorf("old session: code %d, want 3", code)
	}
	v := p.Snapshot(fxTime.Add(2 * time.Second))
	if len(v.Hosts) != 1 || v.Hosts[0].Name != "h1 renamed" || v.Counters.Replaced != 1 || v.Counters.Refused[RefusedPoolFull] != 1 {
		t.Errorf("hosts %+v counters %+v", v.Hosts, v.Counters)
	}

	// The server cap is separate from the host cap.
	s1 := newClient(t, p, RoleServer, "192.0.2.3:2000", serverBody(1, "s1", 0))
	s1.register(fxTime)
	s2 := newClient(t, p, RoleServer, "192.0.2.4:2000", serverBody(2, "s2", 0))
	ch, _ = DecodeChallenge(s2.hello(fxTime)[0].Data)
	s2.tn = ch.TrackerNonce
	if code := errCode(t, s2.send(s2.registerPacket(), fxTime)); code != ErrCodePoolFull {
		t.Errorf("second server: code %d", code)
	}
}

func TestSessionFollowsNewAddress(t *testing.T) {
	p := newTestPool(t, nil)
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	// A NAT gives the host a new port; the answer goes to the new one.
	h.addr = netip.MustParseAddrPort("192.0.2.1:1999")
	out := h.hostUpdate(h.version, 1, fxTime)
	if len(out) != 1 || out[0].Dst != h.addr {
		t.Fatalf("answer to %v, want %s", out, h.addr)
	}
	if v := p.Snapshot(fxTime); v.Hosts[0].Address != "192.0.2.1:1999" {
		t.Errorf("address %s", v.Hosts[0].Address)
	}
}

func TestSnapshotMarks(t *testing.T) {
	p := newTestPool(t, nil)
	hd := fxHostDetails
	hd.Brains = []HostBrain{{Name: "GoalHunter", Version: 0x0001000200030004, Flags: BrainFlagInstalled}}
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", EncodeHostDetails(hd))
	h.read(h.register(fxTime))
	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "same build", 0))
	s.register(fxTime)

	// The host has GoalHunter 0x0001000200030004; it lacks Roost 9.
	s.serverUpdate(false, []HostBrain{{Name: "GoalHunter", Version: 0x0001000200030004}, {Name: "Roost", Version: 9}}, fxTime)
	d := fxSrvDetails
	d.InstanceID = [8]byte{0x80, 2}
	d.Build = [3]byte{1, 9, 3}
	d.Name = "newer build"
	s2 := newClient(t, p, RoleServer, "192.0.2.3:2000", EncodeServerDetails(d))
	s2.register(fxTime)
	s2.serverUpdate(false, []HostBrain{{Name: "GoalHunter", Version: 0x0001000200030004}}, fxTime)

	v := p.Snapshot(fxTime)
	if len(v.Marks) != 2 {
		t.Fatalf("marks %+v", v.Marks)
	}
	m := v.Marks[0]
	if m.ServerName != "same build" || m.BuildsDiffer || len(m.MissingBrains) != 1 || m.MissingBrains[0] != "Roost 0000000000000009" {
		t.Errorf("first mark %+v", m)
	}
	m = v.Marks[1]
	if m.ServerName != "newer build" || !m.BuildsDiffer || len(m.MissingBrains) != 0 {
		t.Errorf("second mark %+v", m)
	}
}

func TestPurgeDropsOldTables(t *testing.T) {
	p := newTestPool(t, nil)
	c := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	c.register(fxTime)
	p.Purge(fxTime.Add(5 * time.Minute))
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.hellos) != 0 || len(p.usedNonces) != 0 || len(p.sessions) != 0 {
		t.Errorf("hellos %d nonces %d sessions %d", len(p.hellos), len(p.usedNonces), len(p.sessions))
	}
}

func TestDropsOtherPackets(t *testing.T) {
	p := newTestPool(t, nil)
	src := netip.MustParseAddrPort("192.0.2.1:1000")
	for _, b := range [][]byte{
		readHex(t, "challenge_host"), // tracker-to-client opcodes
		readHex(t, "registered_host"),
		{'W', 'B', 255, 1, 0, 0, 0, 0}, // not a pool opcode
		append([]byte{'W', 'B', OpHello, 1}, make([]byte, MaxPacket)...),
	} {
		if out := p.Handle(b, src, fxTime); len(out) != 0 {
			t.Errorf("op %d answered", b[2])
		}
	}
	// IPv6 sources are not taken in version 1.
	if out := p.Handle(readHex(t, "hello_host"), netip.MustParseAddrPort("[2001:db8::1]:1000"), fxTime); len(out) != 0 {
		t.Error("IPv6 HELLO answered")
	}
}

func TestParseKeys(t *testing.T) {
	keys, err := ParseKeys(strings.NewReader("# pool keys\n\n1 winbolo-pool-test-key-0001\n 2   another-key-0123456789 \n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(keys[1]) != "winbolo-pool-test-key-0001" || string(keys[2]) != "another-key-0123456789" || len(keys) != 2 {
		t.Errorf("keys %q", keys)
	}
	for _, bad := range []string{
		"",
		"# only a comment\n",
		"1\n",
		"1 a b\n",
		"0 winbolo-pool-test-key-0001\n",
		"256 winbolo-pool-test-key-0001\n",
		"x winbolo-pool-test-key-0001\n",
		"1 short\n",
		"1 " + strings.Repeat("k", 65) + "\n",
		"1 winbolo-pool-test-key-0001\n1 winbolo-pool-test-key-0002\n",
	} {
		if _, err := ParseKeys(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestParseKeysEnv(t *testing.T) {
	keys, err := ParseKeysEnv(" 1=winbolo-pool-test-key-0001 , 2=another=key-0123456789,")
	if err != nil {
		t.Fatal(err)
	}
	if string(keys[1]) != "winbolo-pool-test-key-0001" || string(keys[2]) != "another=key-0123456789" || len(keys) != 2 {
		t.Errorf("keys %q", keys)
	}
	// The same key gives the same bytes from a file line and from the
	// environment form.
	fileKeys, err := ParseKeys(strings.NewReader("1 winbolo-pool-test-key-0001\n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(fileKeys[1]) != string(keys[1]) {
		t.Errorf("file key %q, environment key %q", fileKeys[1], keys[1])
	}
	for _, bad := range []string{
		"",
		" , ,",
		"1",
		"winbolo-pool-test-key-0001",
		"1 winbolo-pool-test-key-0001",
		"1=winbolo pool test key 0001",
		"0=winbolo-pool-test-key-0001",
		"256=winbolo-pool-test-key-0001",
		"x=winbolo-pool-test-key-0001",
		"1=short",
		"1=" + strings.Repeat("k", 65),
		"1=winbolo-pool-test-key-0001,1=winbolo-pool-test-key-0002",
	} {
		if _, err := ParseKeysEnv(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	// An error never repeats the key text.
	_, err = ParseKeysEnv("1=secret")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error %v", err)
	}
}

func TestConcurrentHandle(t *testing.T) {
	p := newTestPool(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := newClientNoCounter(t, p, i)
			if _, err := c.tryRegister(fxTime); err != nil {
				t.Errorf("client %d: %v", i, err)
				return
			}
			for j := 0; j < 20; j++ {
				c.hostUpdate(0, 1, fxTime)
				p.Snapshot(fxTime)
			}
			p.Purge(fxTime)
		}(i)
	}
	wg.Wait()
	if n := len(p.Snapshot(fxTime).Hosts); n != 8 {
		t.Errorf("%d hosts", n)
	}
}

// newClientNoCounter makes a client without the shared nonce counter, for
// use from several goroutines.
func newClientNoCounter(t *testing.T, p *Pool, i int) *client {
	var n [8]byte
	n[0] = 0xEE
	n[7] = byte(i)
	return &client{t: t, p: p, role: RoleHost, addr: netip.MustParseAddrPort(fmt.Sprintf("203.0.113.%d:1000", i+1)),
		nonce: n, body: hostBody(byte(0xA0+i), fmt.Sprint("c", i))}
}

var _ io.Reader = (*countingRand)(nil)

func TestHelloRateLimitTableFull(t *testing.T) {
	p := newTestPool(t, nil)
	p.helloCap = 2
	hello := EncodeHello(Hello{Version: 1, Role: 1, KeyID: 1})
	a := netip.MustParseAddrPort("192.0.2.1:1000")
	b := netip.MustParseAddrPort("192.0.2.2:1000")
	for i := 0; i < HelloLimit; i++ {
		p.Handle(hello, a, fxTime)
	}
	p.Handle(hello, b, fxTime)
	// The table is full. A new address is still answered, every time,
	// and is not recorded.
	c := netip.MustParseAddrPort("192.0.2.3:1000")
	for i := 0; i < HelloLimit+2; i++ {
		if out := p.Handle(hello, c, fxTime); len(out) != 1 || out[0].Data[2] != OpChallenge {
			t.Fatalf("HELLO %d from a new address with the table full: %x", i, out)
		}
	}
	p.mu.Lock()
	n := len(p.hellos)
	p.mu.Unlock()
	if n != 2 {
		t.Errorf("table holds %d addresses, want 2", n)
	}
	// An address already in the table keeps its limit.
	if out := p.Handle(hello, a, fxTime); len(out) != 0 {
		t.Error("HELLO over the limit from a known address answered with the table full")
	}
	// Once old entries are purged there is room again and the limit applies.
	p.Purge(fxTime.Add(HelloWindow))
	for i := 0; i < HelloLimit; i++ {
		p.Handle(hello, c, fxTime.Add(HelloWindow))
	}
	if out := p.Handle(hello, c, fxTime.Add(HelloWindow)); len(out) != 0 {
		t.Error("limit not applied after the table had room")
	}
}

func TestReplacementNeedsSameRole(t *testing.T) {
	p := newTestPool(t, func(c *Config) { c.MaxHosts = 1 })
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", 0))
	s.register(fxTime)

	// A host REGISTER that carries the server's instance id is refused
	// without an answer and does not replace the server.
	d := fxHostDetails
	d.InstanceID = [8]byte{0x80, 1} // serverBody(1, ...) uses this instance id
	h2 := newClient(t, p, RoleHost, "192.0.2.3:1000", EncodeHostDetails(d))
	ch, _ := DecodeChallenge(h2.hello(fxTime)[0].Data)
	h2.tn = ch.TrackerNonce
	if out := h2.send(h2.registerPacket(), fxTime); len(out) != 0 {
		t.Errorf("REGISTER with the other role's instance id answered: %x", out)
	}
	v := p.Snapshot(fxTime)
	if len(v.Hosts) != 1 || len(v.Servers) != 1 || v.Counters.Refused[RefusedInstanceRole] != 1 || v.Counters.Replaced != 0 {
		t.Errorf("hosts %d servers %d counters %+v", len(v.Hosts), len(v.Servers), v.Counters)
	}
	// The server session still works.
	if out := s.serverUpdate(false, nil, fxTime); len(out) != 1 || out[0].Data[2] != OpUpdateAck {
		t.Errorf("server session after the refused REGISTER: %x", out)
	}
	// A server REGISTER with the server's own instance id still replaces it.
	s2 := newClient(t, p, RoleServer, "192.0.2.2:2001", serverBody(1, "s again", 0))
	s2.register(fxTime)
	if v := p.Snapshot(fxTime); len(v.Servers) != 1 || v.Servers[0].Name != "s again" || v.Counters.Replaced != 1 {
		t.Errorf("servers %+v replaced %d", v.Servers, v.Counters.Replaced)
	}
}

// challenge runs HELLO and keeps the tracker nonce, so registerPacket can
// be sent.
func (c *client) challenge(now time.Time) {
	c.t.Helper()
	out := c.hello(now)
	if len(out) != 1 {
		c.t.Fatalf("HELLO: %d answers", len(out))
	}
	ch, err := DecodeChallenge(out[0].Data)
	if err != nil {
		c.t.Fatal(err)
	}
	c.tn = ch.TrackerNonce
}

// TestRestartedServerReplacesItself covers a server that was killed and
// started again: it sends no BYE and comes back with a new instance id at
// the same address.
func TestRestartedServerReplacesItself(t *testing.T) {
	p := newTestPool(t, func(c *Config) { c.MaxServers = 2 })
	h := newClient(t, p, RoleHost, "192.0.2.1:1000", hostBody(1, "h"))
	h.read(h.register(fxTime))
	s1 := newClient(t, p, RoleServer, "192.0.2.2:27500", serverBody(1, "before", 0))
	h.read(s1.register(fxTime))
	h.read(s1.serverUpdate(true, nil, fxTime))
	// Another server on the same address with its own game port stays. It
	// also fills the pool, so the replacement is not held back by the cap.
	d := fxSrvDetails
	d.InstanceID, d.GamePort, d.Name = [8]byte{0x80, 9}, 27501, "other port"
	other := newClient(t, p, RoleServer, "192.0.2.2:27501", EncodeServerDetails(d))
	h.read(other.register(fxTime))

	// A REGISTER for the same address without the pool key replaces nothing.
	s2 := newClient(t, p, RoleServer, "192.0.2.2:27500", serverBody(2, "after", 0))
	s2.challenge(fxTime.Add(time.Second))
	bad := EncodeRegister(Register{Version: 1, Role: RoleServer, KeyID: 1, ClientNonce: s2.nonce,
		TrackerNonce: s2.tn, Body: s2.body}, []byte("not-the-pool-key-at-all"))
	if out := s2.send(bad, fxTime.Add(time.Second)); len(out) != 0 {
		t.Errorf("REGISTER with another key answered: %x", out)
	}
	if v := p.Snapshot(fxTime); len(v.Servers) != 2 || v.Counters.Replaced != 0 {
		t.Fatalf("servers %+v after a REGISTER with another key", v.Servers)
	}

	got := h.read(s2.register(fxTime.Add(time.Second)))
	if ops(got) != "SERVERS" {
		t.Fatalf("host was sent %q, want SERVERS", ops(got))
	}
	l, _ := DecodeServerList(got[0].Body)
	if len(l.Entries) != 2 || l.Entries[0].GamePort != 27501 || l.Entries[1].GamePort != 27500 ||
		l.Entries[1].StartID != [8]byte{0x90, 2} || l.Entries[1].Flags != 0 {
		t.Errorf("entries %+v", l.Entries)
	}
	if v := p.Snapshot(fxTime.Add(time.Second)); len(v.Servers) != 2 || v.Counters.Replaced != 1 || v.Counters.Refused[RefusedPoolFull] != 0 {
		t.Errorf("servers %+v counters %+v", v.Servers, v.Counters)
	}
	if code := errCode(t, s1.serverUpdate(true, nil, fxTime.Add(2*time.Second))); code != ErrCodeSessionUnknown {
		t.Errorf("stopped server: code %d, want 3", code)
	}

	// The address compared is the listed one: a server elsewhere that
	// advertises this address and port takes the place too.
	d = fxSrvDetails
	d.InstanceID, d.Name = [8]byte{0x80, 10}, "advertised"
	d.AdvFamily, d.AdvAddr = FamilyIPv4, [4]byte{192, 0, 2, 2}
	s3 := newClient(t, p, RoleServer, "192.0.2.77:27500", EncodeServerDetails(d))
	s3.register(fxTime.Add(3 * time.Second))
	v := p.Snapshot(fxTime.Add(3 * time.Second))
	if len(v.Servers) != 2 || v.Servers[0].Name != "other port" || v.Servers[1].Name != "advertised" {
		t.Errorf("servers %+v", v.Servers)
	}
}

func TestRestartedHostReplacesItself(t *testing.T) {
	p := newTestPool(t, func(c *Config) { c.MaxHosts = 3 })
	body := func(instance byte, port uint16, name string) []byte {
		d := fxHostDetails
		d.InstanceID, d.ListenPort, d.Name = [8]byte{instance}, port, name
		return EncodeHostDetails(d)
	}
	newClient(t, p, RoleHost, "192.0.2.1:27600", body(1, 27600, "before")).register(fxTime)
	newClient(t, p, RoleHost, "192.0.2.1:27601", body(2, 27601, "other port")).register(fxTime)
	newClient(t, p, RoleHost, "192.0.2.2:27600", body(3, 27600, "other address")).register(fxTime)
	// A server on the host's address with the host's port as its game port
	// is another role and stays.
	d := fxSrvDetails
	d.GamePort = 27600
	newClient(t, p, RoleServer, "192.0.2.1:27600", EncodeServerDetails(d)).register(fxTime)

	// The source port is not compared: a NAT can give a new one.
	newClient(t, p, RoleHost, "192.0.2.1:40000", body(4, 27600, "after")).register(fxTime)
	v := p.Snapshot(fxTime)
	var names []string
	for _, h := range v.Hosts {
		names = append(names, h.Name)
	}
	if got := strings.Join(names, ","); got != "other port,other address,after" {
		t.Errorf("hosts %s", got)
	}
	if len(v.Servers) != 1 || v.Counters.Replaced != 1 {
		t.Errorf("servers %d, replaced %d", len(v.Servers), v.Counters.Replaced)
	}

	// A registration can replace two sessions: one by its instance id, one
	// by its address.
	newClient(t, p, RoleHost, "192.0.2.2:27600", body(4, 27600, "moved")).register(fxTime)
	v = p.Snapshot(fxTime)
	if len(v.Hosts) != 2 || v.Hosts[1].Name != "moved" || v.Counters.Replaced != 3 {
		t.Errorf("hosts %+v, replaced %d", v.Hosts, v.Counters.Replaced)
	}

	// Hosts with no listen port given do not replace each other.
	p = newTestPool(t, nil)
	newClient(t, p, RoleHost, "192.0.2.1:1", body(1, 0, "a")).register(fxTime)
	newClient(t, p, RoleHost, "192.0.2.1:2", body(2, 0, "b")).register(fxTime)
	if n := len(p.Snapshot(fxTime).Hosts); n != 2 {
		t.Errorf("%d hosts with listen port 0, want 2", n)
	}
}

func TestListVersionStart(t *testing.T) {
	// Random, never 0, and not the same from one tracker start to the next.
	seen := make(map[uint32]bool)
	for i := 0; i < 8; i++ {
		v := New(Config{}).Snapshot(fxTime).ListVersion
		if v == 0 {
			t.Error("list version starts at 0")
		}
		seen[v] = true
	}
	if len(seen) < 7 {
		t.Errorf("8 pools started with only %d different list versions", len(seen))
	}
	// Set by Config, and it goes from the highest number to 1, not to 0.
	p := newTestPool(t, func(c *Config) { c.ListVersion = 0xFFFFFFFF })
	if v := p.Snapshot(fxTime).ListVersion; v != 0xFFFFFFFF {
		t.Errorf("list version %d, want the one in Config", v)
	}
	newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", 0)).register(fxTime)
	if v := p.Snapshot(fxTime).ListVersion; v != 1 {
		t.Errorf("list version after the highest is %d, want 1", v)
	}
}

func TestServersPastTheListSize(t *testing.T) {
	var log bytes.Buffer
	p := newTestPool(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	var servers []*client
	add := func(i int) {
		s := newClient(t, p, RoleServer, fmt.Sprintf("192.0.2.%d:2000", 10+i), serverBody(byte(i), fmt.Sprint("s", i), 0))
		s.register(fxTime)
		servers = append(servers, s)
	}
	const text = "more servers than the server list holds"
	for i := 0; i < 16; i++ {
		add(i)
	}
	if v := p.Snapshot(fxTime); v.NotListed != 0 || !v.Servers[15].Listed || strings.Contains(log.String(), text) {
		t.Errorf("16 servers: %d not listed, log %s", v.NotListed, log.String())
	}
	add(16)
	v := p.Snapshot(fxTime)
	if v.NotListed != 1 || v.ListSize != 16 || !v.Servers[15].Listed || v.Servers[16].Listed {
		t.Errorf("17 servers: not listed %d, list size %d", v.NotListed, v.ListSize)
	}
	if n := strings.Count(log.String(), text); n != 1 || !strings.Contains(log.String(), "servers=17 listed=16 not_listed=1") {
		t.Errorf("17 servers: logged %d times: %s", n, log.String())
	}
	// The last server wants hosts, so it takes the place of another one. The
	// number left out is the same and is not logged again.
	servers[16].serverUpdate(true, nil, fxTime)
	v = p.Snapshot(fxTime)
	if v.NotListed != 1 || v.Servers[15].Listed || !v.Servers[16].Listed {
		t.Errorf("after wants hosts: %d not listed", v.NotListed)
	}
	if n := strings.Count(log.String(), text); n != 1 {
		t.Errorf("logged %d times, want 1", n)
	}
	// Back to 16, then 17 again: logged again.
	servers[0].session(OpBye, nil, fxTime)
	if v := p.Snapshot(fxTime); v.NotListed != 0 {
		t.Errorf("after BYE: %d not listed", v.NotListed)
	}
	add(17)
	if n := strings.Count(log.String(), text); n != 2 {
		t.Errorf("logged %d times, want 2", n)
	}
}

func TestNamesAndRegionsArePrintable(t *testing.T) {
	p := newTestPool(t, nil)
	n := 0
	try := func(role byte, region, name string) bool {
		n++
		hd, sd := fxHostDetails, fxSrvDetails
		hd.InstanceID, hd.Region, hd.Name = [8]byte{1, byte(n)}, region, name
		sd.InstanceID, sd.Region, sd.Name = [8]byte{2, byte(n)}, region, name
		body := EncodeHostDetails(hd)
		if role == RoleServer {
			body = EncodeServerDetails(sd)
		}
		c := newClient(t, p, role, fmt.Sprintf("192.0.2.%d:1000", n), body)
		c.challenge(fxTime)
		out := c.send(c.registerPacket(), fxTime)
		return len(out) > 0 && out[0].Data[2] == OpRegistered
	}
	refused := uint64(0)
	for _, role := range []byte{RoleHost, RoleServer} {
		for _, bad := range []string{"a\x1b[31", "a\x00b", "a\nb", "\x1f", "\x7f", "\xff", "\xc3"} {
			if try(role, bad, "name") {
				t.Errorf("%s with region %q registered", roleName(role), bad)
			}
			if try(role, "eu", bad) {
				t.Errorf("%s with name %q registered", roleName(role), bad)
			}
			refused += 2
		}
		for _, good := range []string{"", "a b~", "K\u00f6ln", "\u6771\u4eac"} {
			if !try(role, good, good) {
				t.Errorf("%s with name and region %q refused", roleName(role), good)
			}
		}
	}
	if got := p.Snapshot(fxTime).Counters.Refused[RefusedMalformed]; got != refused {
		t.Errorf("malformed = %d, want %d", got, refused)
	}
}

// TestMarksFollowWhereBrainsComeFrom checks which brains are marked for each
// kind of host and server.
func TestMarksFollowWhereBrainsComeFrom(t *testing.T) {
	const ver = 0x0001000200030004
	installed := []HostBrain{{Name: "GoalHunter", Version: ver, Flags: BrainFlagInstalled}}
	cached := []HostBrain{{Name: "GoalHunter", Version: ver}}
	otherVersion := []HostBrain{{Name: "GoalHunter", Version: 5, Flags: BrainFlagInstalled}}
	cases := []struct {
		name         string
		officialOnly bool
		brains       []HostBrain
		customServer bool
		marked       bool
	}{
		{"official-only host, installed", true, installed, false, false},
		{"official-only host, installed, custom server", true, installed, true, false},
		{"official-only host, in the cache only", true, cached, false, true},
		{"official-only host, in the cache only, custom server", true, cached, true, true},
		{"official-only host, other version", true, otherVersion, false, true},
		{"official-only host, none, custom server", true, nil, true, true},
		{"downloading host, none, custom server", false, nil, true, false},
		{"downloading host, other version, custom server", false, otherVersion, true, false},
		{"downloading host, in the cache, custom server", false, cached, true, false},
		{"downloading host, in the cache, server sends no code", false, cached, false, true},
		{"downloading host, none, server sends no code", false, nil, false, true},
		{"downloading host, installed, server sends no code", false, installed, false, false},
	}
	for _, c := range cases {
		p := newTestPool(t, nil)
		d := fxHostDetails
		d.Brains = c.brains
		d.Flags = HostFlagBrainsFromSrv
		if c.officialOnly {
			d.Flags = HostFlagOfficialOnly
		}
		newClient(t, p, RoleHost, "192.0.2.1:1000", EncodeHostDetails(d)).register(fxTime)
		var flags byte
		if c.customServer {
			flags = ServerFlagCustomCode
		}
		s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "s", flags))
		s.register(fxTime)
		s.serverUpdate(false, []HostBrain{{Name: "GoalHunter", Version: ver}}, fxTime)
		marks := p.Snapshot(fxTime).Marks
		if got := len(marks) == 1; got != c.marked {
			t.Errorf("%s: marks %+v, want marked %v", c.name, marks, c.marked)
		}
	}
}

func TestBrainViewFlags(t *testing.T) {
	p := newTestPool(t, nil)
	d := fxHostDetails
	d.Brains = []HostBrain{
		{Name: "no table, installed", Flags: BrainFlagInstalled},
		{Name: "no table, cache", Flags: 0},
		{Name: "table, same", Flags: BrainFlagHasTable | BrainFlagInstalled | BrainFlagMatchesTable},
		{Name: "table, differs", Flags: BrainFlagHasTable | BrainFlagInstalled},
	}
	newClient(t, p, RoleHost, "192.0.2.1:1000", EncodeHostDetails(d)).register(fxTime)
	text := func(b *bool) string {
		if b == nil {
			return "nil"
		}
		return fmt.Sprint(*b)
	}
	var got []string
	for _, b := range p.Snapshot(fxTime).Hosts[0].Brains {
		got = append(got, text(b.Installed)+" "+text(b.MatchesTable))
	}
	if s := strings.Join(got, ","); s != "true nil,false nil,true true,true false" {
		t.Errorf("installed and matches_table: %s", s)
	}
}
