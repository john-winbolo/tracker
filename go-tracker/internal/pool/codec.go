// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"unicode/utf8"
)

// Wire constants. Every pool packet opens with 'W', 'B', an opcode and the
// pool protocol version. All multi-byte fields are big-endian.
const (
	ProtocolVersion = 1

	OpHello      = 246
	OpChallenge  = 247
	OpRegister   = 248
	OpRegistered = 249
	OpUpdate     = 250
	OpUpdateAck  = 251
	OpServers    = 252
	OpBye        = 253
	OpError      = 254

	// OpFirst and OpLast bound the opcodes the pool owns. They come after
	// the numbers the game uses for its own packets.
	OpFirst = 246
	OpLast  = 254

	RoleHost   = 1
	RoleServer = 2

	FamilyIPv4 = 4

	HeaderSize       = 4
	NonceSize        = 8
	TrackerNonceSize = 16
	MACSize          = 16
	SessionKeySize   = 32

	HelloSize      = 32
	ChallengeSize  = 28
	RegisteredSize = 47
	ErrorSize      = 14

	// registerFixed is the REGISTER bytes before the body.
	registerFixed = 32
	// sessionFixed is the session packet bytes before the body.
	sessionFixed = 18

	// MaxPacket is the largest pool packet either side sends or takes.
	MaxPacket = 1200

	// UpdateInterval and SessionTimeout are the seconds the REGISTERED
	// packet tells the client.
	UpdateInterval = 15
	SessionTimeout = 60
)

// Limits from the body tables.
const (
	MaxRegionLen      = 8
	MaxNameLen        = 32
	MaxBrainNameLen   = 64
	MaxHostBrains     = 12
	MaxServerBrains   = 4
	MaxHostRows       = 16
	MaxServerEntries  = 16
	hostRowSize       = 11
	serverEntrySize   = 24
	serverEntryRegion = 8
)

// ERROR codes.
const (
	ErrCodeVersion        = 1 // protocol version not known
	ErrCodeKeyID          = 2 // key id not known
	ErrCodeSessionUnknown = 3 // session not known
	ErrCodePoolFull       = 4 // pool full
	ErrCodeRefused        = 5 // refused; the tracker does not send this one today
	ErrCodeNoPool         = 6 // the tracker has no pool
)

// Host details flags (REGISTER body, role 1).
const (
	HostFlagOfficialOnly  = 0x01
	HostFlagBrainsFromSrv = 0x02
	HostFlagFullMap       = 0x04
)

// Server details flags (REGISTER body, role 2).
const (
	ServerFlagCustomCode = 0x01
	ServerFlagLobby      = 0x02
	ServerFlagPassword   = 0x04
)

// POOL_SERVERS entry flags.
const (
	EntryFlagWantsHosts = 0x01
	EntryFlagCustomCode = 0x02
)

// Host brain flags (REGISTER body, role 1). A build with no shipped table
// leaves BrainFlagHasTable and BrainFlagMatchesTable clear: it cannot tell
// whether the files are the shipped ones.
const (
	BrainFlagMatchesTable = 0x01 // the files match the shipped table
	BrainFlagInstalled    = 0x02 // in the install folder; clear: in the download cache
	BrainFlagHasTable     = 0x04 // this build has a shipped table
)

// ErrMalformed is returned for a packet whose length or fields do not fit
// its layout.
var ErrMalformed = errors.New("pool: malformed packet")

// IsPoolPacket reports whether b is a pool packet: 'W', 'B', then an opcode
// from 246 to 254. The UDP server tests this before the legacy length test
// so a pool packet of 76 or 111 bytes never reaches the INFO_PACKET decoder.
func IsPoolPacket(b []byte) bool {
	return len(b) >= HeaderSize && b[0] == 'W' && b[1] == 'B' &&
		b[2] >= OpFirst && b[2] <= OpLast
}

func putHeader(b []byte, op, version byte) {
	b[0] = 'W'
	b[1] = 'B'
	b[2] = op
	b[3] = version
}

// MAC returns the first 16 bytes of HMAC-SHA256 over the parts with key.
func MAC(key []byte, parts ...[]byte) [MACSize]byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	var out [MACSize]byte
	copy(out[:], m.Sum(nil))
	return out
}

// SessionKey is HMAC-SHA256(pool key, "WBPS" + client nonce + tracker
// nonce), all 32 bytes.
func SessionKey(poolKey []byte, clientNonce [NonceSize]byte, trackerNonce [TrackerNonceSize]byte) [SessionKeySize]byte {
	m := hmac.New(sha256.New, poolKey)
	m.Write([]byte("WBPS"))
	m.Write(clientNonce[:])
	m.Write(trackerNonce[:])
	var out [SessionKeySize]byte
	copy(out[:], m.Sum(nil))
	return out
}

// TrackerNonce is the challenge value: the first 16 bytes of
// HMAC-SHA256(secret, address 4 + port 2 + client nonce 8 + role 1 +
// key id 1 + time step 8), every number big-endian. The time step is the
// Unix time in seconds divided by 30.
func TrackerNonce(secret []byte, src netip.AddrPort, clientNonce [NonceSize]byte, role, keyID byte, step int64) [TrackerNonceSize]byte {
	var buf [4 + 2 + NonceSize + 1 + 1 + 8]byte
	a := src.Addr().Unmap().As4()
	copy(buf[0:4], a[:])
	binary.BigEndian.PutUint16(buf[4:6], src.Port())
	copy(buf[6:14], clientNonce[:])
	buf[14] = role
	buf[15] = keyID
	binary.BigEndian.PutUint64(buf[16:24], uint64(step))
	return MAC(secret, buf[:])
}

// ---------------------------------------------------------------------------
// Readers and writers for body fields.

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.off+n > len(r.b) {
		r.err = ErrMalformed
		return nil
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s
}

func (r *reader) u8() byte {
	s := r.take(1)
	if s == nil {
		return 0
	}
	return s[0]
}

func (r *reader) u16() uint16 {
	s := r.take(2)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint16(s)
}

func (r *reader) u32() uint32 {
	s := r.take(4)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint32(s)
}

func (r *reader) u64() uint64 {
	s := r.take(8)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint64(s)
}

func (r *reader) fixed(dst []byte) {
	s := r.take(len(dst))
	if s != nil {
		copy(dst, s)
	}
}

// str reads a length byte then that many bytes of text. A length above max
// is malformed.
func (r *reader) str(max int) string {
	n := int(r.u8())
	if r.err != nil {
		return ""
	}
	if n > max {
		r.err = ErrMalformed
		return ""
	}
	return string(r.take(n))
}

// printable reads text like str and refuses bytes below 0x20, 0x7F and
// text that is not valid UTF-8. Names and regions go to the log and to the
// pool page.
func (r *reader) printable(max int) string {
	s := r.str(max)
	if r.err != nil {
		return ""
	}
	if !utf8.ValidString(s) {
		r.err = fmt.Errorf("%w: a name or region is not valid UTF-8", ErrMalformed)
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			r.err = fmt.Errorf("%w: a name or region has control byte 0x%02x", ErrMalformed, s[i])
			return ""
		}
	}
	return s
}

type writer struct{ b []byte }

func (w *writer) u8(v byte)    { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *writer) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *writer) raw(v []byte) { w.b = append(w.b, v...) }

// str writes a length byte then the text, cut to max bytes.
func (w *writer) str(s string, max int) {
	if len(s) > max {
		s = s[:max]
	}
	w.u8(byte(len(s)))
	w.b = append(w.b, s...)
}

// ---------------------------------------------------------------------------
// POOL_HELLO (246), 32 bytes.

// Hello is a client's first packet.
type Hello struct {
	Version     byte
	Role        byte
	KeyID       byte
	ClientNonce [NonceSize]byte
}

// EncodeHello builds a 32-byte POOL_HELLO. Bytes 14 to 31 are zero.
func EncodeHello(h Hello) []byte {
	b := make([]byte, HelloSize)
	putHeader(b, OpHello, h.Version)
	b[4] = h.Role
	b[5] = h.KeyID
	copy(b[6:14], h.ClientNonce[:])
	return b
}

// DecodeHello reads a POOL_HELLO. A packet shorter than 32 bytes is
// malformed; bytes after offset 14 are not read, and a longer packet is
// taken.
func DecodeHello(b []byte) (Hello, error) {
	var h Hello
	if len(b) < HelloSize || !IsPoolPacket(b) || b[2] != OpHello {
		return h, ErrMalformed
	}
	h.Version = b[3]
	h.Role = b[4]
	h.KeyID = b[5]
	copy(h.ClientNonce[:], b[6:14])
	return h, nil
}

// ---------------------------------------------------------------------------
// POOL_CHALLENGE (247), 28 bytes.

// Challenge is the tracker's answer to a HELLO.
type Challenge struct {
	ClientNonce  [NonceSize]byte
	TrackerNonce [TrackerNonceSize]byte
}

// EncodeChallenge builds a 28-byte POOL_CHALLENGE.
func EncodeChallenge(c Challenge) []byte {
	b := make([]byte, ChallengeSize)
	putHeader(b, OpChallenge, ProtocolVersion)
	copy(b[4:12], c.ClientNonce[:])
	copy(b[12:28], c.TrackerNonce[:])
	return b
}

// DecodeChallenge reads a POOL_CHALLENGE.
func DecodeChallenge(b []byte) (Challenge, error) {
	var c Challenge
	if len(b) != ChallengeSize || !IsPoolPacket(b) || b[2] != OpChallenge {
		return c, ErrMalformed
	}
	copy(c.ClientNonce[:], b[4:12])
	copy(c.TrackerNonce[:], b[12:28])
	return c, nil
}

// ---------------------------------------------------------------------------
// POOL_REGISTER (248).

// Register is a client's answer to the challenge. Body holds the encoded
// host or server details.
type Register struct {
	Version      byte
	Role         byte
	KeyID        byte
	ClientNonce  [NonceSize]byte
	TrackerNonce [TrackerNonceSize]byte
	Body         []byte
	MAC          [MACSize]byte
}

// EncodeRegister builds a POOL_REGISTER and fills its MAC with poolKey.
func EncodeRegister(r Register, poolKey []byte) []byte {
	b := make([]byte, registerFixed, registerFixed+len(r.Body)+MACSize)
	putHeader(b, OpRegister, r.Version)
	b[4] = r.Role
	b[5] = r.KeyID
	copy(b[6:14], r.ClientNonce[:])
	copy(b[14:30], r.TrackerNonce[:])
	binary.BigEndian.PutUint16(b[30:32], uint16(len(r.Body)))
	b = append(b, r.Body...)
	mac := MAC(poolKey, b)
	return append(b, mac[:]...)
}

// ParseRegister reads the fixed fields of a POOL_REGISTER and splits off
// the body and the MAC. It does not check the MAC. The packet must end
// right after the MAC.
func ParseRegister(b []byte) (Register, error) {
	var r Register
	if len(b) < registerFixed+MACSize || !IsPoolPacket(b) || b[2] != OpRegister {
		return r, ErrMalformed
	}
	r.Version = b[3]
	r.Role = b[4]
	r.KeyID = b[5]
	copy(r.ClientNonce[:], b[6:14])
	copy(r.TrackerNonce[:], b[14:30])
	n := int(binary.BigEndian.Uint16(b[30:32]))
	if len(b) != registerFixed+n+MACSize {
		return r, ErrMalformed
	}
	r.Body = b[registerFixed : registerFixed+n]
	copy(r.MAC[:], b[registerFixed+n:])
	return r, nil
}

// VerifyRegister reports whether the last 16 bytes of the REGISTER b are
// the MAC with poolKey over every byte before them.
func VerifyRegister(b []byte, poolKey []byte) bool {
	if len(b) < MACSize {
		return false
	}
	want := MAC(poolKey, b[:len(b)-MACSize])
	return hmac.Equal(want[:], b[len(b)-MACSize:])
}

// HostBrain is one brain in a host's REGISTER body. The server UPDATE uses
// the same type and leaves Flags at 0 (it has no flags byte on the wire).
type HostBrain struct {
	Name    string
	Version uint64
	Flags   byte
}

// HostDetails is the REGISTER body for role 1.
type HostDetails struct {
	InstanceID [8]byte
	Build      [3]byte // major, minor, revision
	LinkProto  byte    // BOT_HOST_LINK_PROTO
	ListenPort uint16
	Slots      byte
	SlotsMax   byte
	CPUReserve byte
	Flags      byte
	Region     string
	Name       string
	Brains     []HostBrain
}

// EncodeHostDetails builds the host REGISTER body. Region, name and brain
// names longer than their limits are cut; brains past 12 are dropped.
func EncodeHostDetails(d HostDetails) []byte {
	var w writer
	w.raw(d.InstanceID[:])
	w.raw(d.Build[:])
	w.u8(d.LinkProto)
	w.u16(d.ListenPort)
	w.u8(d.Slots)
	w.u8(d.SlotsMax)
	w.u8(d.CPUReserve)
	w.u8(d.Flags)
	w.str(d.Region, MaxRegionLen)
	w.str(d.Name, MaxNameLen)
	brains := d.Brains
	if len(brains) > MaxHostBrains {
		brains = brains[:MaxHostBrains]
	}
	w.u8(byte(len(brains)))
	for _, br := range brains {
		w.str(br.Name, MaxBrainNameLen)
		w.u64(br.Version)
		w.u8(br.Flags)
	}
	return w.b
}

// DecodeHostDetails reads a host REGISTER body. Bytes after the last brain
// are skipped (a later version adds fields at the end).
func DecodeHostDetails(body []byte) (HostDetails, error) {
	var d HostDetails
	r := reader{b: body}
	r.fixed(d.InstanceID[:])
	r.fixed(d.Build[:])
	d.LinkProto = r.u8()
	d.ListenPort = r.u16()
	d.Slots = r.u8()
	d.SlotsMax = r.u8()
	d.CPUReserve = r.u8()
	d.Flags = r.u8()
	d.Region = r.printable(MaxRegionLen)
	d.Name = r.printable(MaxNameLen)
	n := int(r.u8())
	if r.err == nil && n > MaxHostBrains {
		return HostDetails{}, ErrMalformed
	}
	for i := 0; i < n && r.err == nil; i++ {
		var br HostBrain
		br.Name = r.str(MaxBrainNameLen)
		br.Version = r.u64()
		br.Flags = r.u8()
		d.Brains = append(d.Brains, br)
	}
	if r.err != nil {
		return HostDetails{}, r.err
	}
	return d, nil
}

// ServerDetails is the REGISTER body for role 2.
type ServerDetails struct {
	InstanceID [8]byte
	Build      [3]byte
	LinkProto  byte
	GamePort   uint16
	// AdvFamily is 0 ("use the address this packet came from") or 4.
	AdvFamily byte
	AdvAddr   [4]byte
	// StartID is 8 random bytes the server picks at process start. A host
	// that sees it change for an address knows the server was restarted.
	// It is not used in any key.
	StartID [8]byte
	Flags   byte
	Region  string
	Name    string
}

// EncodeServerDetails builds the server REGISTER body.
func EncodeServerDetails(d ServerDetails) []byte {
	var w writer
	w.raw(d.InstanceID[:])
	w.raw(d.Build[:])
	w.u8(d.LinkProto)
	w.u16(d.GamePort)
	w.u8(d.AdvFamily)
	w.raw(d.AdvAddr[:])
	w.raw(d.StartID[:])
	w.u8(d.Flags)
	w.str(d.Region, MaxRegionLen)
	w.str(d.Name, MaxNameLen)
	return w.b
}

// DecodeServerDetails reads a server REGISTER body. An advertised address
// family other than 0 or 4 is malformed.
func DecodeServerDetails(body []byte) (ServerDetails, error) {
	var d ServerDetails
	r := reader{b: body}
	r.fixed(d.InstanceID[:])
	r.fixed(d.Build[:])
	d.LinkProto = r.u8()
	d.GamePort = r.u16()
	d.AdvFamily = r.u8()
	r.fixed(d.AdvAddr[:])
	r.fixed(d.StartID[:])
	d.Flags = r.u8()
	d.Region = r.printable(MaxRegionLen)
	d.Name = r.printable(MaxNameLen)
	if r.err != nil {
		return ServerDetails{}, r.err
	}
	if d.AdvFamily != 0 && d.AdvFamily != FamilyIPv4 {
		return ServerDetails{}, fmt.Errorf("%w: advertised address family %d", ErrMalformed, d.AdvFamily)
	}
	return d, nil
}

// ---------------------------------------------------------------------------
// POOL_REGISTERED (249), 47 bytes.

// Registered is the tracker's answer to a valid REGISTER.
type Registered struct {
	ClientNonce    [NonceSize]byte
	SessionID      uint64
	UpdateInterval uint16
	Timeout        uint16
	// Addr is the client's address and port as the tracker sees them. The
	// family byte on the wire is always 4 in version 1.
	Addr netip.AddrPort
}

// EncodeRegistered builds a 47-byte POOL_REGISTERED. The MAC is with
// poolKey over bytes 0 to 30 followed by the tracker nonce.
func EncodeRegistered(r Registered, poolKey []byte, trackerNonce [TrackerNonceSize]byte) []byte {
	b := make([]byte, RegisteredSize)
	putHeader(b, OpRegistered, ProtocolVersion)
	copy(b[4:12], r.ClientNonce[:])
	binary.BigEndian.PutUint64(b[12:20], r.SessionID)
	binary.BigEndian.PutUint16(b[20:22], r.UpdateInterval)
	binary.BigEndian.PutUint16(b[22:24], r.Timeout)
	b[24] = FamilyIPv4
	a := r.Addr.Addr().Unmap().As4()
	copy(b[25:29], a[:])
	binary.BigEndian.PutUint16(b[29:31], r.Addr.Port())
	mac := MAC(poolKey, b[:31], trackerNonce[:])
	copy(b[31:47], mac[:])
	return b
}

// DecodeRegistered reads a POOL_REGISTERED and checks its MAC.
func DecodeRegistered(b []byte, poolKey []byte, trackerNonce [TrackerNonceSize]byte) (Registered, error) {
	var r Registered
	if len(b) != RegisteredSize || !IsPoolPacket(b) || b[2] != OpRegistered {
		return r, ErrMalformed
	}
	mac := MAC(poolKey, b[:31], trackerNonce[:])
	if !hmac.Equal(mac[:], b[31:47]) {
		return r, ErrBadMAC
	}
	if b[24] != FamilyIPv4 {
		return r, ErrMalformed
	}
	copy(r.ClientNonce[:], b[4:12])
	r.SessionID = binary.BigEndian.Uint64(b[12:20])
	r.UpdateInterval = binary.BigEndian.Uint16(b[20:22])
	r.Timeout = binary.BigEndian.Uint16(b[22:24])
	r.Addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[25:29])), binary.BigEndian.Uint16(b[29:31]))
	return r, nil
}

// ErrBadMAC is returned by decoders that check a MAC.
var ErrBadMAC = errors.New("pool: bad MAC")

// ---------------------------------------------------------------------------
// Session packets: UPDATE, UPDATE_ACK, SERVERS, BYE.

// SessionPacket is a packet sent after registration.
type SessionPacket struct {
	Op        byte
	Version   byte
	SessionID uint64
	Seq       uint32
	Body      []byte
}

// EncodeSession builds a session packet and fills its MAC with the
// session key.
func EncodeSession(p SessionPacket, sessionKey []byte) []byte {
	b := make([]byte, sessionFixed, sessionFixed+len(p.Body)+MACSize)
	putHeader(b, p.Op, p.Version)
	binary.BigEndian.PutUint64(b[4:12], p.SessionID)
	binary.BigEndian.PutUint32(b[12:16], p.Seq)
	binary.BigEndian.PutUint16(b[16:18], uint16(len(p.Body)))
	b = append(b, p.Body...)
	mac := MAC(sessionKey, b)
	return append(b, mac[:]...)
}

// ParseSession reads the fixed fields of a session packet and splits off
// the body. It does not check the MAC; see VerifySession. The packet must
// end right after the MAC.
func ParseSession(b []byte) (SessionPacket, error) {
	var p SessionPacket
	if len(b) < sessionFixed+MACSize || !IsPoolPacket(b) {
		return p, ErrMalformed
	}
	p.Op = b[2]
	p.Version = b[3]
	p.SessionID = binary.BigEndian.Uint64(b[4:12])
	p.Seq = binary.BigEndian.Uint32(b[12:16])
	n := int(binary.BigEndian.Uint16(b[16:18]))
	if len(b) != sessionFixed+n+MACSize {
		return p, ErrMalformed
	}
	p.Body = b[sessionFixed : sessionFixed+n]
	return p, nil
}

// VerifySession reports whether the last 16 bytes of the session packet b
// are the MAC with sessionKey over every byte before them.
func VerifySession(b []byte, sessionKey []byte) bool {
	return VerifyRegister(b, sessionKey)
}

// DecodeSession parses a session packet and checks its MAC.
func DecodeSession(b []byte, sessionKey []byte) (SessionPacket, error) {
	p, err := ParseSession(b)
	if err != nil {
		return p, err
	}
	if !VerifySession(b, sessionKey) {
		return SessionPacket{}, ErrBadMAC
	}
	return p, nil
}

// HostRow is one row of a host UPDATE: a server the host knows.
type HostRow struct {
	Family byte
	Addr   [4]byte
	Port   uint16
	State  byte // 0 known, 1 announcing, 2 connected
	Seats  byte
	PingMS uint16 // 0xFFFF when not known
}

// Host row states.
const (
	RowKnown      = 0
	RowAnnouncing = 1
	RowConnected  = 2
)

// PingUnknown is the ping value for a row with no ping.
const PingUnknown = 0xFFFF

// HostUpdate is the UPDATE body from a host.
type HostUpdate struct {
	FreeSlots   byte
	SlotsInUse  byte
	FreeCPU     byte // 255 when not known
	ListVersion uint32
	Rows        []HostRow
}

// EncodeHostUpdate builds a host UPDATE body. Rows past 16 are dropped.
func EncodeHostUpdate(u HostUpdate) []byte {
	var w writer
	w.u8(u.FreeSlots)
	w.u8(u.SlotsInUse)
	w.u8(u.FreeCPU)
	w.u32(u.ListVersion)
	rows := u.Rows
	if len(rows) > MaxHostRows {
		rows = rows[:MaxHostRows]
	}
	w.u8(byte(len(rows)))
	for _, row := range rows {
		w.u8(row.Family)
		w.raw(row.Addr[:])
		w.u16(row.Port)
		w.u8(row.State)
		w.u8(row.Seats)
		w.u16(row.PingMS)
	}
	return w.b
}

// DecodeHostUpdate reads a host UPDATE body. A row count above 16 is
// malformed. Bytes after the last row are skipped.
func DecodeHostUpdate(body []byte) (HostUpdate, error) {
	var u HostUpdate
	r := reader{b: body}
	u.FreeSlots = r.u8()
	u.SlotsInUse = r.u8()
	u.FreeCPU = r.u8()
	u.ListVersion = r.u32()
	n := int(r.u8())
	if r.err == nil && n > MaxHostRows {
		return HostUpdate{}, ErrMalformed
	}
	for i := 0; i < n && r.err == nil; i++ {
		var row HostRow
		row.Family = r.u8()
		r.fixed(row.Addr[:])
		row.Port = r.u16()
		row.State = r.u8()
		row.Seats = r.u8()
		row.PingMS = r.u16()
		u.Rows = append(u.Rows, row)
	}
	if r.err != nil {
		return HostUpdate{}, r.err
	}
	return u, nil
}

// Server game states in a server UPDATE.
const (
	StateLobby     = 0
	StateCountdown = 1
	StateRunning   = 2
	StateGameOver  = 3
)

// ServerUpdate is the UPDATE body from a server.
type ServerUpdate struct {
	State       byte
	Humans      byte
	Bots        byte
	BotsLocal   byte // run on the server itself
	BotsPool    byte // run on pool hosts
	BotsPlayers byte // run on players' computers
	BotsHeld    byte
	OwnSlots    byte
	WantsHosts  bool
	Brains      []HostBrain // Flags is not on the wire and stays 0
}

// BotsOverSlots is how many bots the server runs itself past its own slots:
// bots it wants a Bot Host to run and that none has taken.
func (u *ServerUpdate) BotsOverSlots() int {
	return max(0, int(u.BotsLocal)-int(u.OwnSlots))
}

// EncodeServerUpdate builds a server UPDATE body. Brains past 4 are
// dropped.
func EncodeServerUpdate(u ServerUpdate) []byte {
	var w writer
	w.u8(u.State)
	w.u8(u.Humans)
	w.u8(u.Bots)
	w.u8(u.BotsLocal)
	w.u8(u.BotsPool)
	w.u8(u.BotsPlayers)
	w.u8(u.BotsHeld)
	w.u8(u.OwnSlots)
	if u.WantsHosts {
		w.u8(1)
	} else {
		w.u8(0)
	}
	brains := u.Brains
	if len(brains) > MaxServerBrains {
		brains = brains[:MaxServerBrains]
	}
	w.u8(byte(len(brains)))
	for _, br := range brains {
		w.str(br.Name, MaxBrainNameLen)
		w.u64(br.Version)
	}
	return w.b
}

// DecodeServerUpdate reads a server UPDATE body. A brain count above 4 is
// malformed. Any non-zero "wants hosts" byte is taken as true.
func DecodeServerUpdate(body []byte) (ServerUpdate, error) {
	var u ServerUpdate
	r := reader{b: body}
	u.State = r.u8()
	u.Humans = r.u8()
	u.Bots = r.u8()
	u.BotsLocal = r.u8()
	u.BotsPool = r.u8()
	u.BotsPlayers = r.u8()
	u.BotsHeld = r.u8()
	u.OwnSlots = r.u8()
	u.WantsHosts = r.u8() != 0
	n := int(r.u8())
	if r.err == nil && n > MaxServerBrains {
		return ServerUpdate{}, ErrMalformed
	}
	for i := 0; i < n && r.err == nil; i++ {
		var br HostBrain
		br.Name = r.str(MaxBrainNameLen)
		br.Version = r.u64()
		u.Brains = append(u.Brains, br)
	}
	if r.err != nil {
		return ServerUpdate{}, r.err
	}
	return u, nil
}

// UpdateAck is the UPDATE_ACK body.
type UpdateAck struct {
	ListVersion uint32
	Hosts       byte
	Servers     byte
	FreeSlots   uint16
}

// EncodeUpdateAck builds an UPDATE_ACK body.
func EncodeUpdateAck(a UpdateAck) []byte {
	var w writer
	w.u32(a.ListVersion)
	w.u8(a.Hosts)
	w.u8(a.Servers)
	w.u16(a.FreeSlots)
	return w.b
}

// DecodeUpdateAck reads an UPDATE_ACK body.
func DecodeUpdateAck(body []byte) (UpdateAck, error) {
	var a UpdateAck
	r := reader{b: body}
	a.ListVersion = r.u32()
	a.Hosts = r.u8()
	a.Servers = r.u8()
	a.FreeSlots = r.u16()
	return a, r.err
}

// ServerEntry is one entry of the POOL_SERVERS list.
type ServerEntry struct {
	Family   byte
	Addr     [4]byte
	GamePort uint16
	StartID  [8]byte // ServerDetails.StartID, as the server sent it
	Flags    byte
	Region   string // up to 8 bytes, zero filled on the wire
}

// ServerList is the POOL_SERVERS body.
type ServerList struct {
	Version uint32
	Entries []ServerEntry
}

// EncodeServerList builds a POOL_SERVERS body. Entries past 16 are
// dropped.
func EncodeServerList(l ServerList) []byte {
	var w writer
	w.u32(l.Version)
	entries := l.Entries
	if len(entries) > MaxServerEntries {
		entries = entries[:MaxServerEntries]
	}
	w.u8(byte(len(entries)))
	for _, e := range entries {
		w.u8(e.Family)
		w.raw(e.Addr[:])
		w.u16(e.GamePort)
		w.raw(e.StartID[:])
		w.u8(e.Flags)
		var region [serverEntryRegion]byte
		copy(region[:], e.Region)
		w.raw(region[:])
	}
	return w.b
}

// DecodeServerList reads a POOL_SERVERS body. The region is read up to its
// first zero byte.
func DecodeServerList(body []byte) (ServerList, error) {
	var l ServerList
	r := reader{b: body}
	l.Version = r.u32()
	n := int(r.u8())
	if r.err == nil && n > MaxServerEntries {
		return ServerList{}, ErrMalformed
	}
	for i := 0; i < n && r.err == nil; i++ {
		var e ServerEntry
		e.Family = r.u8()
		r.fixed(e.Addr[:])
		e.GamePort = r.u16()
		r.fixed(e.StartID[:])
		e.Flags = r.u8()
		region := r.take(serverEntryRegion)
		for j, c := range region {
			if c == 0 {
				region = region[:j]
				break
			}
		}
		e.Region = string(region)
		l.Entries = append(l.Entries, e)
	}
	if r.err != nil {
		return ServerList{}, r.err
	}
	return l, nil
}

// ---------------------------------------------------------------------------
// POOL_ERROR (254), 14 bytes, no MAC.

// ErrorPacket is a refusal.
type ErrorPacket struct {
	// ID is the session id or client nonce of the packet it answers.
	ID      [8]byte
	Code    byte
	Highest byte // the highest pool protocol version the tracker knows
}

// EncodeError builds a 14-byte POOL_ERROR.
func EncodeError(e ErrorPacket) []byte {
	b := make([]byte, ErrorSize)
	putHeader(b, OpError, ProtocolVersion)
	copy(b[4:12], e.ID[:])
	b[12] = e.Code
	b[13] = e.Highest
	return b
}

// DecodeError reads a POOL_ERROR.
func DecodeError(b []byte) (ErrorPacket, error) {
	var e ErrorPacket
	if len(b) != ErrorSize || !IsPoolPacket(b) || b[2] != OpError {
		return e, ErrMalformed
	}
	copy(e.ID[:], b[4:12])
	e.Code = b[12]
	e.Highest = b[13]
	return e, nil
}
