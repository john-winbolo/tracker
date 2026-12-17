// SPDX-License-Identifier: GPL-3.0-or-later

// Package pool runs the bot pool: Bot Hosts and servers register with the
// tracker under a pool key, and the tracker sends each host the list of
// servers in the pool. The protocol is described in docs/BOT_POOL_PROTOCOL.md
// at the top of this repository.
//
// The package does no network I/O. Handle takes one received datagram and
// returns the packets to send; the UDP server sends them. The clock is
// passed in, so tests can move time without sleeping. The package does not
// use internal/registry: pool sessions are separate from the game list.
package pool

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Times and limits.
const (
	// Timeout is how long a session lives with no valid UPDATE.
	Timeout = SessionTimeout * time.Second
	// TimeStep is the length of one challenge time step. A REGISTER may
	// answer a challenge from the current or the previous step.
	TimeStep = 30 * time.Second
	// HelloLimit HELLOs are answered per address in HelloWindow. Several
	// hosts and servers can be behind one address, and all of them register
	// at the same time after a tracker restart.
	HelloLimit  = 16
	HelloWindow = 10 * time.Second
	// DefaultMaxHosts and DefaultMaxServers are the default caps.
	DefaultMaxHosts   = 64
	DefaultMaxServers = 64

	// maxHelloAddrs bounds the rate limit table. When it is full, a HELLO
	// from an address not in it is answered without being recorded, so
	// that address has no limit until the table has room again. This is
	// safe because the CHALLENGE is smaller than the HELLO and the tracker
	// keeps no state for it; dropping such HELLOs instead would let a flood
	// from forged addresses stop every new registration. Addresses already
	// in the table keep their limit.
	maxHelloAddrs = 65536
	// usedNonceLife is how long an accepted (client nonce, tracker nonce)
	// pair is remembered, so a repeated REGISTER cannot make a second
	// session. It is longer than the two time steps a nonce is valid for.
	usedNonceLife = 3 * TimeStep
)

// Refusal reasons, the keys of Counters.Refused.
const (
	RefusedNoPool    = "no_pool"
	RefusedVersion   = "version"
	RefusedKeyID     = "key_id"
	RefusedOldNonce  = "old_nonce"
	RefusedBadMAC    = "bad_mac"
	RefusedRepeated  = "repeated"
	RefusedMalformed = "malformed"
	RefusedPoolFull  = "pool_full"
	// RefusedInstanceRole is a REGISTER whose instance id belongs to a
	// live session of the other role.
	RefusedInstanceRole = "instance_role"
)

// Config sets up a Pool.
type Config struct {
	// Keys maps key id to pool key. With no keys the pool is off and every
	// client packet is answered with error 6.
	Keys map[byte][]byte
	// MaxHosts and MaxServers cap the sessions of each role. Zero means
	// the default (64).
	MaxHosts   int
	MaxServers int
	// Logger receives the pool's log lines. Nil uses slog.Default().
	Logger *slog.Logger
	// Secret is the challenge secret. Nil makes a random one; tests set it
	// to get fixed tracker nonces.
	Secret []byte
	// Rand supplies session ids. Nil uses crypto/rand.
	Rand io.Reader
	// ListVersion is the server list version at start. Zero picks a random
	// one, so a host that still holds a version from before a tracker
	// restart does not name the current version by chance and miss the new
	// list. Tests set it.
	ListVersion uint32
}

// Packet is one datagram to send.
type Packet struct {
	Dst  netip.AddrPort
	Data []byte
}

// Counters are the pool's totals since start.
type Counters struct {
	Registrations uint64            // REGISTERs accepted
	Refused       map[string]uint64 // HELLOs and REGISTERs refused, by reason
	HellosLimited uint64            // HELLOs dropped by the rate limit
	EndedByTime   uint64            // sessions ended after 60 s with no UPDATE
	EndedByBye    uint64            // sessions ended by BYE
	Replaced      uint64            // sessions replaced by a new registration
	SessionBadMAC uint64            // session packets dropped for a wrong MAC
	OldSequence   uint64            // session packets dropped for an old sequence number
	UnknownID     uint64            // session packets for a session not known (error 3)
}

type session struct {
	id           uint64
	role         byte
	keyID        byte
	key          [SessionKeySize]byte
	clientNonce  [NonceSize]byte
	trackerNonce [TrackerNonceSize]byte
	addr         netip.AddrPort // where answers go; follows the client's NAT mapping
	regAddr      netip.Addr     // the source address of the REGISTER
	registeredAt time.Time
	order        uint64 // registration order, for the server list
	lastUpdate   time.Time
	rxSeq        uint32 // highest sequence number taken from the client
	txSeq        uint32 // last sequence number sent to the client
	updates      uint64

	host     HostDetails
	server   ServerDetails
	hostUpd  *HostUpdate
	srvUpd   *ServerUpdate
	instance [8]byte
	// overSince is when the server began to run more bots than its own
	// slots; zero while it does not.
	overSince time.Time
}

type usedNonce struct {
	sessionID uint64
	expires   time.Time
}

// Pool holds the sessions and the server list. It is safe for concurrent
// use.
type Pool struct {
	mu         sync.Mutex
	keys       map[byte][]byte
	maxHosts   int
	maxServers int
	log        *slog.Logger
	secret     []byte
	rand       io.Reader

	sessions   map[uint64]*session
	byInstance map[[8]byte]uint64
	usedNonces map[[NonceSize + TrackerNonceSize]byte]usedNonce
	hellos     map[[4]byte][]time.Time
	helloCap   int    // most addresses in hellos; maxHelloAddrs, smaller in tests
	version    uint32 // server list version, never 0
	unlisted   int    // servers the list had no room for at the last change
	order      uint64
	counters   Counters
}

// New makes a Pool. It panics if it cannot read random bytes, as
// crypto/rand does not fail on supported systems.
func New(cfg Config) *Pool {
	p := &Pool{
		keys:       cfg.Keys,
		maxHosts:   cfg.MaxHosts,
		maxServers: cfg.MaxServers,
		log:        cfg.Logger,
		secret:     cfg.Secret,
		rand:       cfg.Rand,
		sessions:   make(map[uint64]*session),
		byInstance: make(map[[8]byte]uint64),
		usedNonces: make(map[[NonceSize + TrackerNonceSize]byte]usedNonce),
		hellos:     make(map[[4]byte][]time.Time),
		helloCap:   maxHelloAddrs,
		version:    cfg.ListVersion,
	}
	p.counters.Refused = make(map[string]uint64)
	if p.maxHosts == 0 {
		p.maxHosts = DefaultMaxHosts
	}
	if p.maxServers == 0 {
		p.maxServers = DefaultMaxServers
	}
	if p.log == nil {
		p.log = slog.Default()
	}
	if p.rand == nil {
		p.rand = rand.Reader
	}
	if p.secret == nil {
		p.secret = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, p.secret); err != nil {
			panic("pool: no random bytes for the challenge secret: " + err.Error())
		}
	}
	for p.version == 0 {
		var b [4]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			panic("pool: no random bytes for the list version: " + err.Error())
		}
		p.version = binary.BigEndian.Uint32(b[:])
	}
	return p
}

// Enabled reports whether the pool has a key.
func (p *Pool) Enabled() bool { return len(p.keys) > 0 }

// step returns the challenge time step for now.
func step(now time.Time) int64 { return now.Unix() / int64(TimeStep/time.Second) }

// Handle processes one received datagram that IsPoolPacket accepted and
// returns the packets to send.
func (p *Pool) Handle(b []byte, src netip.AddrPort, now time.Time) []Packet {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if !src.Addr().Is4() || len(b) > MaxPacket || !IsPoolPacket(b) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []Packet
	if p.expireLocked(now) {
		p.bumpLocked(&out)
	}

	switch b[2] {
	case OpHello:
		p.handleHello(b, src, now, &out)
	case OpRegister:
		p.handleRegister(b, src, now, &out)
	case OpUpdate, OpBye:
		p.handleSession(b, src, now, &out)
	default:
		// Tracker-to-client opcodes.
		p.log.Debug("pool: dropped packet with an opcode the tracker does not take", "op", b[2], "src", src.String())
	}
	return out
}

// Purge ends sessions that have had no valid UPDATE for 60 s and drops old
// rate limit and nonce entries. It returns the SERVERS packets to send when
// the server list changed.
func (p *Pool) Purge(now time.Time) []Packet {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Packet
	if p.expireLocked(now) {
		p.bumpLocked(&out)
	}
	for a, ts := range p.hellos {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= HelloWindow {
			delete(p.hellos, a)
		}
	}
	for k, u := range p.usedNonces {
		if !now.Before(u.expires) {
			delete(p.usedNonces, k)
		}
	}
	return out
}

func errorTo(dst netip.AddrPort, id [8]byte, code byte) Packet {
	return Packet{Dst: dst, Data: EncodeError(ErrorPacket{ID: id, Code: code, Highest: ProtocolVersion})}
}

func (p *Pool) refuse(reason string) { p.counters.Refused[reason]++ }

// helloAllowed applies the HELLO rate limit: HelloLimit in HelloWindow per
// address. Only answered HELLOs count.
func (p *Pool) helloAllowed(a netip.Addr, now time.Time) bool {
	k := a.As4()
	ts := p.hellos[k]
	keep := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < HelloWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= HelloLimit {
		p.hellos[k] = keep
		return false
	}
	if _, known := p.hellos[k]; !known && len(p.hellos) >= p.helloCap {
		// The table is full: answer without recording (see maxHelloAddrs).
		return true
	}
	p.hellos[k] = append(keep, now)
	return true
}

func (p *Pool) handleHello(b []byte, src netip.AddrPort, now time.Time, out *[]Packet) {
	h, err := DecodeHello(b)
	if err != nil {
		p.log.Debug("pool: malformed HELLO", "src", src.String(), "len", len(b))
		return
	}
	if !p.helloAllowed(src.Addr(), now) {
		p.counters.HellosLimited++
		p.log.Debug("pool: HELLO over the rate limit", "src", src.String())
		return
	}
	switch {
	case !p.Enabled():
		p.refuse(RefusedNoPool)
		*out = append(*out, errorTo(src, h.ClientNonce, ErrCodeNoPool))
		return
	case h.Version != ProtocolVersion:
		p.refuse(RefusedVersion)
		*out = append(*out, errorTo(src, h.ClientNonce, ErrCodeVersion))
		return
	case p.keys[h.KeyID] == nil:
		p.refuse(RefusedKeyID)
		*out = append(*out, errorTo(src, h.ClientNonce, ErrCodeKeyID))
		return
	case h.Role != RoleHost && h.Role != RoleServer:
		p.refuse(RefusedMalformed)
		p.log.Debug("pool: HELLO with unknown role", "src", src.String(), "role", h.Role)
		return
	}
	tn := TrackerNonce(p.secret, src, h.ClientNonce, h.Role, h.KeyID, step(now))
	*out = append(*out, Packet{Dst: src, Data: EncodeChallenge(Challenge{ClientNonce: h.ClientNonce, TrackerNonce: tn})})
}

func (p *Pool) handleRegister(b []byte, src netip.AddrPort, now time.Time, out *[]Packet) {
	if len(b) < 14 {
		return
	}
	var cn [NonceSize]byte
	copy(cn[:], b[6:14])
	if !p.Enabled() {
		p.refuse(RefusedNoPool)
		*out = append(*out, errorTo(src, cn, ErrCodeNoPool))
		return
	}
	if b[3] != ProtocolVersion {
		p.refuse(RefusedVersion)
		*out = append(*out, errorTo(src, cn, ErrCodeVersion))
		return
	}
	r, err := ParseRegister(b)
	if err != nil {
		p.refuse(RefusedMalformed)
		p.log.Debug("pool: malformed REGISTER", "src", src.String(), "len", len(b))
		return
	}
	poolKey := p.keys[r.KeyID]
	if poolKey == nil {
		p.refuse(RefusedKeyID)
		*out = append(*out, errorTo(src, cn, ErrCodeKeyID))
		return
	}
	if r.Role != RoleHost && r.Role != RoleServer {
		p.refuse(RefusedMalformed)
		return
	}

	// The tracker nonce must be one this tracker made for this address,
	// client nonce, role and key id in the current or previous time step.
	st := step(now)
	cur := TrackerNonce(p.secret, src, r.ClientNonce, r.Role, r.KeyID, st)
	prev := TrackerNonce(p.secret, src, r.ClientNonce, r.Role, r.KeyID, st-1)
	if !hmac.Equal(cur[:], r.TrackerNonce[:]) && !hmac.Equal(prev[:], r.TrackerNonce[:]) {
		p.refuse(RefusedOldNonce)
		p.log.Debug("pool: REGISTER with a tracker nonce that is old or not ours", "src", src.String())
		return
	}
	if !VerifyRegister(b, poolKey) {
		p.refuse(RefusedBadMAC)
		p.log.Debug("pool: REGISTER with a wrong MAC", "src", src.String())
		return
	}

	// A REGISTER sent again (a lost REGISTERED, or a recorded packet) does
	// not make a second session. While the session it made is live, the
	// same REGISTERED is sent again; after that it is dropped.
	var nk [NonceSize + TrackerNonceSize]byte
	copy(nk[:NonceSize], r.ClientNonce[:])
	copy(nk[NonceSize:], r.TrackerNonce[:])
	if u, ok := p.usedNonces[nk]; ok && now.Before(u.expires) {
		if s := p.sessions[u.sessionID]; s != nil {
			*out = append(*out, p.registeredPacket(s, poolKey))
			return
		}
		p.refuse(RefusedRepeated)
		return
	}

	s := &session{
		role:         r.Role,
		keyID:        r.KeyID,
		key:          SessionKey(poolKey, r.ClientNonce, r.TrackerNonce),
		clientNonce:  r.ClientNonce,
		trackerNonce: r.TrackerNonce,
		addr:         src,
		regAddr:      src.Addr(),
		registeredAt: now,
		lastUpdate:   now,
	}
	switch r.Role {
	case RoleHost:
		d, err := DecodeHostDetails(r.Body)
		if err != nil {
			p.refuse(RefusedMalformed)
			p.log.Info("pool: host REGISTER with a malformed body", "src", src.String(), "err", err)
			return
		}
		s.host = d
		s.instance = d.InstanceID
	case RoleServer:
		d, err := DecodeServerDetails(r.Body)
		if err != nil {
			p.refuse(RefusedMalformed)
			p.log.Info("pool: server REGISTER with a malformed body", "src", src.String(), "err", err)
			return
		}
		s.server = d
		s.instance = d.InstanceID
	}

	// A registration replaces the live session with the same instance id.
	// A program that was stopped without a BYE comes back with a new
	// instance id, so it also replaces any session of the same role at the
	// same address. The MAC has been checked above, so only a holder of the
	// pool key gets here. Replaced sessions do not count against the cap.
	var old *session
	if id, ok := p.byInstance[s.instance]; ok {
		old = p.sessions[id]
	}
	if old != nil && old.role != r.Role {
		// Only a session of the same role is replaced. Otherwise a host
		// could replace a server and take the host count past the cap.
		p.refuse(RefusedInstanceRole)
		p.log.Info("pool: registration refused, instance id belongs to a session of the other role",
			"src", src.String(), "role", roleName(r.Role), "session", hexID(old.id))
		return
	}
	var replaced []*session
	for _, o := range p.sortedLocked() {
		if o == old || s.sameEndpoint(o) {
			replaced = append(replaced, o)
		}
	}
	if len(replaced) == 0 {
		hosts, servers := p.countsLocked()
		if (r.Role == RoleHost && hosts >= p.maxHosts) || (r.Role == RoleServer && servers >= p.maxServers) {
			p.refuse(RefusedPoolFull)
			p.log.Info("pool: registration refused, pool full", "src", src.String(), "role", roleName(r.Role))
			*out = append(*out, errorTo(src, cn, ErrCodePoolFull))
			return
		}
	}

	id, ok := p.newSessionID()
	if !ok {
		p.log.Error("pool: no random bytes for a session id")
		return
	}
	s.id = id
	if old != nil {
		// The same program registers again, for a new name for example.
		// Its next UPDATE ends the time if it has ended.
		s.overSince = old.overSince
	}
	p.order++
	s.order = p.order

	listChanged := r.Role == RoleServer
	for _, o := range replaced {
		p.removeLocked(o)
		p.counters.Replaced++
		p.log.Info("pool: session replaced by a new registration",
			"old_session", hexID(o.id), "session", hexID(s.id), "role", roleName(s.role),
			"same_instance", o == old)
	}
	p.sessions[s.id] = s
	p.byInstance[s.instance] = s.id
	p.usedNonces[nk] = usedNonce{sessionID: s.id, expires: now.Add(usedNonceLife)}
	p.counters.Registrations++

	p.log.Info("pool: registered", "session", hexID(s.id), "role", roleName(s.role),
		"name", s.name(), "region", s.region(), "addr", src.String())

	*out = append(*out, p.registeredPacket(s, poolKey))
	if listChanged {
		// Pushes the new list to every host, this one included.
		p.bumpLocked(out)
	} else if s.role == RoleHost {
		*out = append(*out, p.serversPacket(s))
	}
}

func (p *Pool) registeredPacket(s *session, poolKey []byte) Packet {
	return Packet{Dst: s.addr, Data: EncodeRegistered(Registered{
		ClientNonce:    s.clientNonce,
		SessionID:      s.id,
		UpdateInterval: UpdateInterval,
		Timeout:        SessionTimeout,
		Addr:           s.addr,
	}, poolKey, s.trackerNonce)}
}

func (p *Pool) newSessionID() (uint64, bool) {
	var b [8]byte
	for i := 0; i < 16; i++ {
		if _, err := io.ReadFull(p.rand, b[:]); err != nil {
			return 0, false
		}
		id := binary.BigEndian.Uint64(b[:])
		if id != 0 && p.sessions[id] == nil {
			return id, true
		}
	}
	return 0, false
}

func (p *Pool) handleSession(b []byte, src netip.AddrPort, now time.Time, out *[]Packet) {
	sp, err := ParseSession(b)
	if err != nil {
		p.log.Debug("pool: malformed session packet", "src", src.String(), "len", len(b))
		return
	}
	var idBytes [8]byte
	binary.BigEndian.PutUint64(idBytes[:], sp.SessionID)
	if !p.Enabled() {
		*out = append(*out, errorTo(src, idBytes, ErrCodeNoPool))
		return
	}
	if sp.Version != ProtocolVersion {
		*out = append(*out, errorTo(src, idBytes, ErrCodeVersion))
		return
	}
	s := p.sessions[sp.SessionID]
	if s == nil {
		p.counters.UnknownID++
		*out = append(*out, errorTo(src, idBytes, ErrCodeSessionUnknown))
		return
	}
	if !VerifySession(b, s.key[:]) {
		p.counters.SessionBadMAC++
		p.log.Debug("pool: session packet with a wrong MAC", "session", hexID(s.id), "src", src.String())
		return
	}
	if sp.Seq <= s.rxSeq {
		p.counters.OldSequence++
		p.log.Debug("pool: session packet with an old sequence number",
			"session", hexID(s.id), "seq", sp.Seq, "highest", s.rxSeq)
		return
	}

	switch sp.Op {
	case OpBye:
		s.rxSeq = sp.Seq
		p.removeLocked(s)
		p.counters.EndedByBye++
		p.log.Info("pool: session ended by BYE", "session", hexID(s.id), "role", roleName(s.role), "name", s.name())
		if s.role == RoleServer {
			p.bumpLocked(out)
		}
		return
	case OpUpdate:
		var hu HostUpdate
		var su ServerUpdate
		if s.role == RoleHost {
			hu, err = DecodeHostUpdate(sp.Body)
		} else {
			su, err = DecodeServerUpdate(sp.Body)
		}
		if err != nil {
			p.log.Debug("pool: malformed UPDATE body", "session", hexID(s.id), "err", err)
			return
		}
		s.rxSeq = sp.Seq
		if s.addr != src {
			p.log.Info("pool: session moved to a new address", "session", hexID(s.id), "from", s.addr.String(), "to", src.String())
			s.addr = src
		}
		s.lastUpdate = now
		s.updates++

		listChanged := false
		if s.role == RoleHost {
			s.hostUpd = &hu
		} else {
			before := s.srvUpd != nil && s.srvUpd.WantsHosts
			s.srvUpd = &su
			if su.BotsOverSlots() == 0 {
				s.overSince = time.Time{}
			} else if s.overSince.IsZero() {
				s.overSince = now
			}
			listChanged = before != su.WantsHosts
		}
		*out = append(*out, p.updateAckPacket(s))
		if listChanged {
			p.bumpLocked(out)
		} else if s.role == RoleHost && hu.ListVersion != p.version {
			// A host that names another version than the current one is
			// sent the list again. This is how a lost SERVERS is resent.
			*out = append(*out, p.serversPacket(s))
		}
	}
}

func (p *Pool) updateAckPacket(s *session) Packet {
	hosts, servers := p.countsLocked()
	free := 0
	for _, o := range p.sessions {
		if o.role == RoleHost && o.hostUpd != nil {
			free += int(o.hostUpd.FreeSlots)
		}
	}
	if free > 0xFFFF {
		free = 0xFFFF
	}
	body := EncodeUpdateAck(UpdateAck{
		ListVersion: p.version,
		Hosts:       clampByte(hosts),
		Servers:     clampByte(servers),
		FreeSlots:   uint16(free),
	})
	return p.sessionPacket(s, OpUpdateAck, body)
}

func (p *Pool) serversPacket(s *session) Packet {
	return p.sessionPacket(s, OpServers, EncodeServerList(p.listLocked()))
}

func (p *Pool) sessionPacket(s *session, op byte, body []byte) Packet {
	s.txSeq++
	return Packet{Dst: s.addr, Data: EncodeSession(SessionPacket{
		Op:        op,
		Version:   ProtocolVersion,
		SessionID: s.id,
		Seq:       s.txSeq,
		Body:      body,
	}, s.key[:])}
}

// bumpLocked raises the list version and sends the new list to every host.
func (p *Pool) bumpLocked(out *[]Packet) {
	p.version++
	if p.version == 0 {
		p.version = 1
	}
	_, servers := p.countsLocked()
	unlisted := max(0, servers-MaxServerEntries)
	if unlisted > 0 && unlisted != p.unlisted {
		p.log.Warn("pool: more servers than the server list holds, the rest are not sent to hosts",
			"servers", servers, "listed", MaxServerEntries, "not_listed", unlisted)
	}
	p.unlisted = unlisted
	for _, s := range p.sortedLocked() {
		if s.role == RoleHost {
			*out = append(*out, p.serversPacket(s))
		}
	}
}

// expireLocked ends sessions with no valid UPDATE for Timeout. It reports
// whether a server session ended.
func (p *Pool) expireLocked(now time.Time) bool {
	serverGone := false
	for _, s := range p.sessions {
		if now.Sub(s.lastUpdate) > Timeout {
			p.removeLocked(s)
			p.counters.EndedByTime++
			p.log.Info("pool: session ended, no UPDATE for 60 s",
				"session", hexID(s.id), "role", roleName(s.role), "name", s.name())
			if s.role == RoleServer {
				serverGone = true
			}
		}
	}
	return serverGone
}

func (p *Pool) removeLocked(s *session) {
	delete(p.sessions, s.id)
	if p.byInstance[s.instance] == s.id {
		delete(p.byInstance, s.instance)
	}
}

func (p *Pool) countsLocked() (hosts, servers int) {
	for _, s := range p.sessions {
		if s.role == RoleHost {
			hosts++
		} else {
			servers++
		}
	}
	return
}

// sortedLocked returns the sessions in registration order.
func (p *Pool) sortedLocked() []*session {
	out := make([]*session, 0, len(p.sessions))
	for _, s := range p.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].order < out[j].order })
	return out
}

func (s *session) wantsHosts() bool { return s.srvUpd != nil && s.srvUpd.WantsHosts }

// serverAddr is the address put in the server list: the advertised
// address, or the source of the REGISTER when the family is 0.
func (s *session) serverAddr() [4]byte {
	if s.server.AdvFamily == FamilyIPv4 {
		return s.server.AdvAddr
	}
	return s.regAddr.As4()
}

// sameEndpoint reports whether o is a session of the same role at the same
// place as s: the same listed address and game port for a server, the same
// source address and listen port for a host. Listen port 0 says the port is
// not known, so it matches nothing.
func (s *session) sameEndpoint(o *session) bool {
	if s.role != o.role {
		return false
	}
	if s.role == RoleServer {
		return s.serverAddr() == o.serverAddr() && s.server.GamePort == o.server.GamePort
	}
	return s.addr.Addr() == o.addr.Addr() && s.host.ListenPort == o.host.ListenPort && s.host.ListenPort != 0
}

// listedServers picks the servers that go in the server list out of
// sessions, which are in registration order: servers that want hosts first,
// then by time of registration, at most 16.
func listedServers(sessions []*session) []*session {
	var servers []*session
	for _, s := range sessions {
		if s.role == RoleServer {
			servers = append(servers, s)
		}
	}
	sort.SliceStable(servers, func(i, j int) bool {
		return servers[i].wantsHosts() && !servers[j].wantsHosts()
	})
	if len(servers) > MaxServerEntries {
		servers = servers[:MaxServerEntries]
	}
	return servers
}

// listLocked builds the server list.
func (p *Pool) listLocked() ServerList {
	l := ServerList{Version: p.version}
	for _, s := range listedServers(p.sortedLocked()) {
		var flags byte
		if s.wantsHosts() {
			flags |= EntryFlagWantsHosts
		}
		if s.server.Flags&ServerFlagCustomCode != 0 {
			flags |= EntryFlagCustomCode
		}
		l.Entries = append(l.Entries, ServerEntry{
			Family:   FamilyIPv4,
			Addr:     s.serverAddr(),
			GamePort: s.server.GamePort,
			StartID:  s.server.StartID,
			Flags:    flags,
			Region:   s.server.Region,
		})
	}
	return l
}

func (s *session) name() string {
	if s.role == RoleHost {
		return s.host.Name
	}
	return s.server.Name
}

func (s *session) region() string {
	if s.role == RoleHost {
		return s.host.Region
	}
	return s.server.Region
}

func roleName(r byte) string {
	switch r {
	case RoleHost:
		return "host"
	case RoleServer:
		return "server"
	}
	return "unknown"
}

func hexID(id uint64) string {
	const digits = "0123456789abcdef"
	var b [16]byte
	for i := 15; i >= 0; i-- {
		b[i] = digits[id&0xF]
		id >>= 4
	}
	return string(b[:])
}

func clampByte(n int) byte {
	if n > 255 {
		return 255
	}
	return byte(n)
}
