// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The fixtures in testdata/ are complete packets with correct MACs, and the
// two join_proof files. The game's C codecs decode the same files, so the
// two repos cannot drift.
// Run "go test ./internal/pool -run TestFixtureFiles -update" to write them
// again after a deliberate change to the wire format.
var update = flag.Bool("update", false, "write the testdata fixtures")

// Fixed inputs every fixture is made from.
var (
	fxPoolKey   = []byte("winbolo-pool-test-key-0001") // key id 1, 26 bytes
	fxKeyID     = byte(1)
	fxSecret    = seqBytes(0x00, 32) // the tracker's challenge secret
	fxTime      = time.Unix(1764115200, 0)
	fxHostAddr  = netip.MustParseAddrPort("192.0.2.10:27600")
	fxSrvAddr   = netip.MustParseAddrPort("198.51.100.20:27500")
	fxHostNonce = [8]byte(seqBytes(0x01, 8))
	fxSrvNonce  = [8]byte(seqBytes(0x21, 8))
	fxHostID    = uint64(0x0a0b0c0d0e0f1011)
	fxSrvID     = uint64(0x5152535455565758)

	fxHostDetails = HostDetails{
		InstanceID: [8]byte(seqBytes(0x11, 8)),
		Build:      [3]byte{1, 9, 2},
		LinkProto:  3,
		ListenPort: 27600,
		Slots:      3,
		SlotsMax:   6,
		CPUReserve: 20,
		Flags:      HostFlagOfficialOnly | HostFlagFullMap,
		Region:     "eu",
		Name:       "vps-london",
		Brains: []HostBrain{
			{Name: "GoalHunter", Version: 0x0001000200030004, Flags: BrainFlagMatchesTable},
			{Name: "Roost", Version: 7, Flags: 0},
		},
	}
	fxSrvDetails = ServerDetails{
		InstanceID: [8]byte(seqBytes(0x31, 8)),
		Build:      [3]byte{1, 9, 2},
		LinkProto:  3,
		GamePort:   27500,
		AdvFamily:  0,
		StartID:    [8]byte(seqBytes(0x41, 8)),
		Flags:      ServerFlagLobby,
		Region:     "us",
		Name:       "WinBolo US",
	}
	fxHostUpdate = HostUpdate{
		FreeSlots:   2,
		SlotsInUse:  1,
		FreeCPU:     55,
		ListVersion: 2,
		Rows: []HostRow{
			{Family: FamilyIPv4, Addr: [4]byte{198, 51, 100, 20}, Port: 27500, State: RowConnected, Seats: 1, PingMS: 85},
		},
	}
	fxSrvUpdate = ServerUpdate{
		State: StateRunning, Humans: 3, Bots: 4, BotsLocal: 1, BotsPool: 2, BotsPlayers: 1,
		BotsHeld: 0, OwnSlots: 2, WantsHosts: true,
		Brains: []HostBrain{{Name: "GoalHunter", Version: 0x0001000200030004}},
	}
)

func seqBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func fxStep() int64 { return step(fxTime) }

func fxHostTN() [16]byte {
	return TrackerNonce(fxSecret, fxHostAddr, fxHostNonce, RoleHost, fxKeyID, fxStep())
}

func fxSrvTN() [16]byte {
	return TrackerNonce(fxSecret, fxSrvAddr, fxSrvNonce, RoleServer, fxKeyID, fxStep())
}

func fxHostKey() [32]byte { return SessionKey(fxPoolKey, fxHostNonce, fxHostTN()) }
func fxSrvKey() [32]byte  { return SessionKey(fxPoolKey, fxSrvNonce, fxSrvTN()) }

// fxServerList is the list the host is sent after it registers: the server
// registered first and has not sent an UPDATE yet.
func fxServerList() ServerList {
	return ServerList{Version: 2, Entries: []ServerEntry{{
		Family:   FamilyIPv4,
		Addr:     [4]byte{198, 51, 100, 20},
		GamePort: 27500,
		StartID:  fxSrvDetails.StartID,
		Flags:    0,
		Region:   "us",
	}}}
}

// Inputs of the join proof vector.
var (
	fxJoinCookie = [JoinCookieSize]byte(seqBytes(0xa0, JoinCookieSize))
	fxJoinSlots  = byte(3)
	fxJoinName   = "vps-london"
	fxJoinPort   = uint16(27600)
)

type fixture struct {
	name    string
	comment []string
	data    []byte
}

// buildFixtures makes every fixture packet from the fixed inputs.
func buildFixtures() []fixture {
	hostTN, srvTN := fxHostTN(), fxSrvTN()
	hostKey, srvKey := fxHostKey(), fxSrvKey()
	common := []string{
		fmt.Sprintf("pool key %q (key id %d)", fxPoolKey, fxKeyID),
		fmt.Sprintf("tracker challenge secret %x, time %d (step %d)", fxSecret, fxTime.Unix(), fxStep()),
	}
	hostCtx := append(append([]string{}, common...),
		fmt.Sprintf("host %s, client nonce %x, tracker nonce %x", fxHostAddr, fxHostNonce, hostTN),
		fmt.Sprintf("host session id %016x, session key %x", fxHostID, hostKey))
	srvCtx := append(append([]string{}, common...),
		fmt.Sprintf("server %s, client nonce %x, tracker nonce %x", fxSrvAddr, fxSrvNonce, srvTN),
		fmt.Sprintf("server session id %016x, session key %x", fxSrvID, srvKey))
	with := func(first string, ctx []string) []string { return append([]string{first}, ctx...) }
	joinCtx := func(first string) []string {
		return []string{first, common[0],
			fmt.Sprintf("cookie %x, slots %d, name %q, listen port %d", fxJoinCookie, fxJoinSlots, fxJoinName, fxJoinPort)}
	}

	return []fixture{
		{"hello_host", with("POOL_HELLO (246) from a Bot Host", hostCtx),
			EncodeHello(Hello{Version: 1, Role: RoleHost, KeyID: fxKeyID, ClientNonce: fxHostNonce})},
		{"challenge_host", with("POOL_CHALLENGE (247) to the Bot Host", hostCtx),
			EncodeChallenge(Challenge{ClientNonce: fxHostNonce, TrackerNonce: hostTN})},
		{"register_host", with("POOL_REGISTER (248) from the Bot Host: vps-london, eu, build 1.9.2, 2 brains; MAC with the pool key", hostCtx),
			EncodeRegister(Register{Version: 1, Role: RoleHost, KeyID: fxKeyID, ClientNonce: fxHostNonce,
				TrackerNonce: hostTN, Body: EncodeHostDetails(fxHostDetails)}, fxPoolKey)},
		{"registered_host", with("POOL_REGISTERED (249) to the Bot Host; MAC with the pool key over bytes 0-30 then the tracker nonce", hostCtx),
			EncodeRegistered(Registered{ClientNonce: fxHostNonce, SessionID: fxHostID,
				UpdateInterval: 15, Timeout: 60, Addr: fxHostAddr}, fxPoolKey, hostTN)},
		{"hello_server", with("POOL_HELLO (246) from a server", srvCtx),
			EncodeHello(Hello{Version: 1, Role: RoleServer, KeyID: fxKeyID, ClientNonce: fxSrvNonce})},
		{"challenge_server", with("POOL_CHALLENGE (247) to the server", srvCtx),
			EncodeChallenge(Challenge{ClientNonce: fxSrvNonce, TrackerNonce: srvTN})},
		{"register_server", with("POOL_REGISTER (248) from the server: WinBolo US, us, game port 27500, family 0, lobby; MAC with the pool key", srvCtx),
			EncodeRegister(Register{Version: 1, Role: RoleServer, KeyID: fxKeyID, ClientNonce: fxSrvNonce,
				TrackerNonce: srvTN, Body: EncodeServerDetails(fxSrvDetails)}, fxPoolKey)},
		{"registered_server", with("POOL_REGISTERED (249) to the server", srvCtx),
			EncodeRegistered(Registered{ClientNonce: fxSrvNonce, SessionID: fxSrvID,
				UpdateInterval: 15, Timeout: 60, Addr: fxSrvAddr}, fxPoolKey, srvTN)},
		{"servers_host", with("POOL_SERVERS (252) to the Bot Host after REGISTERED, seq 1, list version 2, one entry; MAC with the host session key", hostCtx),
			EncodeSession(SessionPacket{Op: OpServers, Version: 1, SessionID: fxHostID, Seq: 1,
				Body: EncodeServerList(fxServerList())}, hostKey[:])},
		{"update_host", with("POOL_UPDATE (250) from the Bot Host, seq 1, holds list version 2, one row; MAC with the host session key", hostCtx),
			EncodeSession(SessionPacket{Op: OpUpdate, Version: 1, SessionID: fxHostID, Seq: 1,
				Body: EncodeHostUpdate(fxHostUpdate)}, hostKey[:])},
		{"update_ack_host", with("POOL_UPDATE_ACK (251) to the Bot Host, seq 2: list version 2, 1 host, 1 server, 2 free slots", hostCtx),
			EncodeSession(SessionPacket{Op: OpUpdateAck, Version: 1, SessionID: fxHostID, Seq: 2,
				Body: EncodeUpdateAck(UpdateAck{ListVersion: 2, Hosts: 1, Servers: 1, FreeSlots: 2})}, hostKey[:])},
		{"update_server", with("POOL_UPDATE (250) from the server, seq 1: running, wants hosts, one brain; MAC with the server session key", srvCtx),
			EncodeSession(SessionPacket{Op: OpUpdate, Version: 1, SessionID: fxSrvID, Seq: 1,
				Body: EncodeServerUpdate(fxSrvUpdate)}, srvKey[:])},
		{"bye_host", with("POOL_BYE (253) from the Bot Host, seq 2, no body", hostCtx),
			EncodeSession(SessionPacket{Op: OpBye, Version: 1, SessionID: fxHostID, Seq: 2}, hostKey[:])},
		{"error_session_unknown", with("POOL_ERROR (254) code 3 (session not known) for the host session id; no MAC", hostCtx),
			EncodeError(ErrorPacket{ID: u64Bytes(fxHostID), Code: ErrCodeSessionUnknown, Highest: 1})},
		{"error_no_pool", with("POOL_ERROR (254) code 6 (the tracker has no pool) for the host's client nonce; no MAC", hostCtx),
			EncodeError(ErrorPacket{ID: fxHostNonce, Code: ErrCodeNoPool, Highest: 1})},
		{"join_proof_input", joinCtx("HMAC input of the join proof (not a packet): WBPJ, cookie 16, slots 1, host name 32, listen port 2"),
			joinProofInput(fxJoinCookie, fxJoinSlots, fxJoinName, fxJoinPort)},
		{"join_proof_key_field", joinCtx("key field of the join packet (not a packet): HMAC-SHA256 of join_proof_input as 64 lower-case hex characters"),
			[]byte(JoinProof(fxPoolKey, fxJoinCookie, fxJoinSlots, fxJoinName, fxJoinPort))},
	}
}

func u64Bytes(v uint64) [8]byte {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}

// formatHex writes a fixture file: comment lines starting with '#', then
// the bytes as hex, 16 to a line.
func formatHex(f fixture) []byte {
	var sb strings.Builder
	for _, c := range f.comment {
		sb.WriteString("# " + c + "\n")
	}
	fmt.Fprintf(&sb, "# %d bytes\n", len(f.data))
	for i := 0; i < len(f.data); i += 16 {
		end := i + 16
		if end > len(f.data) {
			end = len(f.data)
		}
		parts := make([]string, 0, 16)
		for _, c := range f.data[i:end] {
			parts = append(parts, fmt.Sprintf("%02x", c))
		}
		sb.WriteString(strings.Join(parts, " ") + "\n")
	}
	return []byte(sb.String())
}

// readHex reads a fixture file: '#' lines are skipped, the rest is hex
// with any white space.
func readHex(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	var digits strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		digits.WriteString(strings.Join(strings.Fields(line), ""))
	}
	b, err := hex.DecodeString(digits.String())
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

func TestFixtureFiles(t *testing.T) {
	fixtures := buildFixtures()
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range fixtures {
			if err := os.WriteFile(filepath.Join("testdata", f.name+".hex"), formatHex(f), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	var names []string
	for _, f := range fixtures {
		names = append(names, f.name)
		got := readHex(t, f.name)
		if !bytes.Equal(got, f.data) {
			t.Errorf("%s: file bytes differ from the encoder\nfile:    %x\nencoder: %x", f.name, got, f.data)
		}
	}
	// No stray files in testdata.
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	for _, e := range entries {
		n := strings.TrimSuffix(e.Name(), ".hex")
		if i := sort.SearchStrings(names, n); i == len(names) || names[i] != n {
			t.Errorf("testdata/%s has no fixture in buildFixtures", e.Name())
		}
	}
}
