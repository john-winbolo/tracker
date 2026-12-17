// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"
)

// hmac16 is an independent MAC for checking the fixtures: it does not use
// the package's MAC function.
func hmac16(key []byte, data ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)[:16]
}

func TestIsPoolPacket(t *testing.T) {
	cases := []struct {
		b    []byte
		want bool
	}{
		{[]byte{'W', 'B', 246, 1}, true},
		{[]byte{'W', 'B', 254, 0}, true},
		{[]byte{'W', 'B', 255, 0}, false},
		{[]byte{'W', 'B', 245, 1}, false},
		{[]byte{'W', 'B', 160, 1}, false},
		{[]byte{'W', 'B', 246}, false},
		{[]byte{'W', 'B', 'K', 'A'}, false},
		{[]byte{'W', 'B', 156, 0, 0, 0, 0, 0}, false},
		{[]byte{'B', 'o', 'l', 'o'}, false},
	}
	for _, c := range cases {
		if got := IsPoolPacket(c.b); got != c.want {
			t.Errorf("IsPoolPacket(%x) = %v, want %v", c.b, got, c.want)
		}
	}
}

func TestHelloFixture(t *testing.T) {
	b := readHex(t, "hello_host")
	if len(b) != 32 {
		t.Fatalf("len = %d, want 32", len(b))
	}
	if !bytes.Equal(b[0:4], []byte{'W', 'B', 246, 1}) || b[4] != RoleHost || b[5] != 1 {
		t.Errorf("header or role or key id wrong: %x", b[:6])
	}
	if !bytes.Equal(b[6:14], fxHostNonce[:]) || !bytes.Equal(b[14:32], make([]byte, 18)) {
		t.Errorf("nonce or zero fill wrong: %x", b[6:])
	}
	h, err := DecodeHello(b)
	if err != nil {
		t.Fatal(err)
	}
	want := Hello{Version: 1, Role: RoleHost, KeyID: 1, ClientNonce: fxHostNonce}
	if h != want {
		t.Errorf("got %+v, want %+v", h, want)
	}
	if _, err := DecodeHello(b[:31]); err == nil {
		t.Error("31-byte HELLO decoded")
	}
}

func TestChallengeFixture(t *testing.T) {
	b := readHex(t, "challenge_host")
	if len(b) != 28 || b[2] != OpChallenge {
		t.Fatalf("len %d op %d", len(b), b[2])
	}
	// The tracker nonce is HMAC-SHA256 over address, port, client nonce,
	// role, key id and the 30 s step.
	var in []byte
	in = append(in, 192, 0, 2, 10)
	in = binary.BigEndian.AppendUint16(in, 27600)
	in = append(in, fxHostNonce[:]...)
	in = append(in, RoleHost, 1)
	in = binary.BigEndian.AppendUint64(in, uint64(fxTime.Unix()/30))
	if want := hmac16(fxSecret, in); !bytes.Equal(b[12:28], want) {
		t.Errorf("tracker nonce = %x, want %x", b[12:28], want)
	}
	c, err := DecodeChallenge(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientNonce != fxHostNonce || c.TrackerNonce != fxHostTN() {
		t.Errorf("got %+v", c)
	}
}

func TestRegisterHostFixture(t *testing.T) {
	b := readHex(t, "register_host")
	n := int(binary.BigEndian.Uint16(b[30:32]))
	if len(b) != 32+n+16 {
		t.Fatalf("len %d, body length %d", len(b), n)
	}
	if want := hmac16(fxPoolKey, b[:len(b)-16]); !bytes.Equal(b[len(b)-16:], want) {
		t.Errorf("MAC = %x, want %x", b[len(b)-16:], want)
	}
	tn := fxHostTN()
	if !bytes.Equal(b[14:30], tn[:]) || !bytes.Equal(b[6:14], fxHostNonce[:]) || b[4] != RoleHost || b[5] != 1 {
		t.Errorf("fixed fields wrong: %x", b[:32])
	}
	body := b[32 : 32+n]
	// instance 8, build 3, proto 1, listen port 2, slots, ceiling, reserve, flags
	if !bytes.Equal(body[0:8], fxHostDetails.InstanceID[:]) || !bytes.Equal(body[8:11], []byte{1, 9, 2}) ||
		body[11] != 3 || binary.BigEndian.Uint16(body[12:14]) != 27600 ||
		body[14] != 3 || body[15] != 6 || body[16] != 20 || body[17] != 0x05 {
		t.Errorf("host details fixed part wrong: %x", body[:18])
	}
	if body[18] != 2 || string(body[19:21]) != "eu" || body[21] != 10 || string(body[22:32]) != "vps-london" {
		t.Errorf("region or name wrong: %x", body[18:32])
	}
	if body[32] != 2 || body[33] != 10 || string(body[34:44]) != "GoalHunter" ||
		binary.BigEndian.Uint64(body[44:52]) != 0x0001000200030004 || body[52] != 1 {
		t.Errorf("first brain wrong: %x", body[32:53])
	}

	r, err := ParseRegister(b)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRegister(b, fxPoolKey) {
		t.Error("VerifyRegister failed")
	}
	d, err := DecodeHostDetails(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d, fxHostDetails) {
		t.Errorf("got %+v\nwant %+v", d, fxHostDetails)
	}
	if !bytes.Equal(EncodeRegister(r, fxPoolKey), b) {
		t.Error("re-encode differs")
	}
}

func TestRegisterServerFixture(t *testing.T) {
	b := readHex(t, "register_server")
	if want := hmac16(fxPoolKey, b[:len(b)-16]); !bytes.Equal(b[len(b)-16:], want) {
		t.Errorf("MAC wrong")
	}
	r, err := ParseRegister(b)
	if err != nil {
		t.Fatal(err)
	}
	body := r.Body
	// instance 8, build 3, proto 1, game port 2, family 1 + address 4,
	// server start id 8, flags 1, region, name
	if binary.BigEndian.Uint16(body[12:14]) != 27500 || body[14] != 0 ||
		!bytes.Equal(body[15:19], []byte{0, 0, 0, 0}) || !bytes.Equal(body[19:27], fxSrvDetails.StartID[:]) ||
		body[27] != ServerFlagLobby || body[28] != 2 || string(body[29:31]) != "us" {
		t.Errorf("server details wrong: %x", body)
	}
	d, err := DecodeServerDetails(body)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d, fxSrvDetails) {
		t.Errorf("got %+v\nwant %+v", d, fxSrvDetails)
	}
}

func TestRegisteredFixture(t *testing.T) {
	b := readHex(t, "registered_host")
	if len(b) != 47 {
		t.Fatalf("len = %d, want 47", len(b))
	}
	tn := fxHostTN()
	if want := hmac16(fxPoolKey, b[:31], tn[:]); !bytes.Equal(b[31:], want) {
		t.Errorf("MAC = %x, want %x", b[31:], want)
	}
	if binary.BigEndian.Uint64(b[12:20]) != fxHostID || binary.BigEndian.Uint16(b[20:22]) != 15 ||
		binary.BigEndian.Uint16(b[22:24]) != 60 || b[24] != 4 ||
		!bytes.Equal(b[25:29], []byte{192, 0, 2, 10}) || binary.BigEndian.Uint16(b[29:31]) != 27600 {
		t.Errorf("fields wrong: %x", b[:31])
	}
	r, err := DecodeRegistered(b, fxPoolKey, tn)
	if err != nil {
		t.Fatal(err)
	}
	if r.SessionID != fxHostID || r.Addr != fxHostAddr || r.ClientNonce != fxHostNonce {
		t.Errorf("got %+v", r)
	}
	if _, err := DecodeRegistered(b, []byte("another-key-of-16-bytes"), tn); err != ErrBadMAC {
		t.Errorf("wrong key: err = %v, want ErrBadMAC", err)
	}
}

func TestSessionKey(t *testing.T) {
	tn := fxHostTN()
	m := hmac.New(sha256.New, fxPoolKey)
	m.Write([]byte("WBPS"))
	m.Write(fxHostNonce[:])
	m.Write(tn[:])
	want := m.Sum(nil)
	got := fxHostKey()
	if !bytes.Equal(got[:], want) {
		t.Errorf("session key = %x, want %x", got, want)
	}
}

// checkSession checks a session packet fixture's layout and MAC with an
// independent HMAC and returns its body.
func checkSession(t *testing.T, name string, key [32]byte, op byte, id uint64, seq uint32) []byte {
	t.Helper()
	b := readHex(t, name)
	n := int(binary.BigEndian.Uint16(b[16:18]))
	if len(b) != 18+n+16 {
		t.Fatalf("%s: len %d, body length %d", name, len(b), n)
	}
	if b[0] != 'W' || b[1] != 'B' || b[2] != op || b[3] != 1 ||
		binary.BigEndian.Uint64(b[4:12]) != id || binary.BigEndian.Uint32(b[12:16]) != seq {
		t.Errorf("%s: header wrong: %x", name, b[:18])
	}
	if want := hmac16(key[:], b[:len(b)-16]); !bytes.Equal(b[len(b)-16:], want) {
		t.Errorf("%s: MAC wrong", name)
	}
	p, err := DecodeSession(b, key[:])
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !bytes.Equal(EncodeSession(p, key[:]), b) {
		t.Errorf("%s: re-encode differs", name)
	}
	return p.Body
}

func TestHostUpdateFixture(t *testing.T) {
	body := checkSession(t, "update_host", fxHostKey(), OpUpdate, fxHostID, 1)
	if len(body) != 8+11 || body[7] != 1 || binary.BigEndian.Uint32(body[3:7]) != 2 {
		t.Errorf("body wrong: %x", body)
	}
	// row: family 1, address 4, port 2, state 1, seats 1, ping 2
	row := body[8:]
	if row[0] != 4 || !bytes.Equal(row[1:5], []byte{198, 51, 100, 20}) || binary.BigEndian.Uint16(row[5:7]) != 27500 ||
		row[7] != RowConnected || row[8] != 1 || binary.BigEndian.Uint16(row[9:11]) != 85 {
		t.Errorf("row wrong: %x", row)
	}
	u, err := DecodeHostUpdate(body)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u, fxHostUpdate) {
		t.Errorf("got %+v", u)
	}
	// A later version may add fields at the end; they are skipped.
	if u2, err := DecodeHostUpdate(append(append([]byte{}, body...), 9, 9, 9)); err != nil || !reflect.DeepEqual(u2, fxHostUpdate) {
		t.Errorf("extra bytes: %+v, %v", u2, err)
	}
}

func TestServerUpdateFixture(t *testing.T) {
	body := checkSession(t, "update_server", fxSrvKey(), OpUpdate, fxSrvID, 1)
	if !bytes.Equal(body[:10], []byte{2, 3, 4, 1, 2, 1, 0, 2, 1, 1}) {
		t.Errorf("fixed part wrong: %x", body[:10])
	}
	u, err := DecodeServerUpdate(body)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u, fxSrvUpdate) {
		t.Errorf("got %+v", u)
	}
}

func TestUpdateAckFixture(t *testing.T) {
	body := checkSession(t, "update_ack_host", fxHostKey(), OpUpdateAck, fxHostID, 2)
	if !bytes.Equal(body, []byte{0, 0, 0, 2, 1, 1, 0, 2}) {
		t.Errorf("body = %x", body)
	}
	a, err := DecodeUpdateAck(body)
	if err != nil || a != (UpdateAck{ListVersion: 2, Hosts: 1, Servers: 1, FreeSlots: 2}) {
		t.Errorf("got %+v, %v", a, err)
	}
}

func TestServersFixture(t *testing.T) {
	body := checkSession(t, "servers_host", fxHostKey(), OpServers, fxHostID, 1)
	if len(body) != 5+24 || binary.BigEndian.Uint32(body[0:4]) != 2 || body[4] != 1 {
		t.Fatalf("body wrong: %x", body)
	}
	// entry: family 1, address 4, game port 2, server start id 8, flags 1, region 8
	e := body[5:]
	if e[0] != 4 || !bytes.Equal(e[1:5], []byte{198, 51, 100, 20}) || binary.BigEndian.Uint16(e[5:7]) != 27500 ||
		!bytes.Equal(e[7:15], fxSrvDetails.StartID[:]) || e[15] != 0 ||
		!bytes.Equal(e[16:24], []byte{'u', 's', 0, 0, 0, 0, 0, 0}) {
		t.Errorf("entry wrong: %x", e)
	}
	l, err := DecodeServerList(body)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(l, fxServerList()) {
		t.Errorf("got %+v", l)
	}
}

func TestByeFixture(t *testing.T) {
	body := checkSession(t, "bye_host", fxHostKey(), OpBye, fxHostID, 2)
	if len(body) != 0 {
		t.Errorf("body = %x", body)
	}
}

func TestErrorFixtures(t *testing.T) {
	b := readHex(t, "error_session_unknown")
	if len(b) != 14 || b[2] != OpError || b[12] != 3 || b[13] != 1 || binary.BigEndian.Uint64(b[4:12]) != fxHostID {
		t.Errorf("error_session_unknown = %x", b)
	}
	e, err := DecodeError(readHex(t, "error_no_pool"))
	if err != nil || e.Code != ErrCodeNoPool || e.ID != fxHostNonce || e.Highest != 1 {
		t.Errorf("error_no_pool: %+v, %v", e, err)
	}
}

func TestMalformedBodies(t *testing.T) {
	hostBody := EncodeHostDetails(fxHostDetails)
	for n := 0; n < len(hostBody); n++ {
		if _, err := DecodeHostDetails(hostBody[:n]); err == nil {
			t.Errorf("host details cut to %d bytes decoded", n)
		}
	}
	srvBody := EncodeServerDetails(fxSrvDetails)
	for n := 0; n < len(srvBody); n++ {
		if _, err := DecodeServerDetails(srvBody[:n]); err == nil {
			t.Errorf("server details cut to %d bytes decoded", n)
		}
	}
	// Advertised family 6 is not known in version 1.
	bad := append([]byte{}, srvBody...)
	bad[14] = 6
	if _, err := DecodeServerDetails(bad); err == nil {
		t.Error("family 6 decoded")
	}
	// A region of 9 bytes is over the limit.
	d := fxHostDetails
	body := EncodeHostDetails(d)
	body[18] = 9
	if _, err := DecodeHostDetails(body); err == nil {
		t.Error("region length 9 decoded")
	}
	// 17 rows is over the limit.
	u := EncodeHostUpdate(HostUpdate{})
	u[7] = 17
	u = append(u, make([]byte, 17*11)...)
	if _, err := DecodeHostUpdate(u); err == nil {
		t.Error("17 rows decoded")
	}
	// A session packet whose body length does not match its size.
	pkt := readHex(t, "update_host")
	if _, err := ParseSession(pkt[:len(pkt)-1]); err == nil {
		t.Error("short session packet parsed")
	}
	if _, err := ParseSession(append(append([]byte{}, pkt...), 0)); err == nil {
		t.Error("long session packet parsed")
	}
	reg := readHex(t, "register_host")
	if _, err := ParseRegister(reg[:len(reg)-1]); err == nil {
		t.Error("short REGISTER parsed")
	}
}

func TestLargestHostRegister(t *testing.T) {
	d := HostDetails{Region: "12345678", Name: string(bytes.Repeat([]byte{'n'}, 32))}
	for i := 0; i < MaxHostBrains; i++ {
		d.Brains = append(d.Brains, HostBrain{Name: string(bytes.Repeat([]byte{'b'}, 64))})
	}
	pkt := EncodeRegister(Register{Version: 1, Role: RoleHost, KeyID: 1, Body: EncodeHostDetails(d)}, fxPoolKey)
	// 32 fixed + 949 body + 16 MAC.
	if len(pkt) != 997 || len(pkt) > MaxPacket {
		t.Errorf("largest host REGISTER = %d bytes, want 997", len(pkt))
	}
}

// TestJoinProof checks the join proof against values worked out outside this
// package.
func TestJoinProof(t *testing.T) {
	const (
		wantInput = "5742504a" + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf" + "03" +
			"7670732d6c6f6e646f6e" + "00000000000000000000000000000000000000000000" + "6bd0"
		wantField = "7a807c86f4f10b3ce44e36511456d34d8431d8c0d5c60f96cd6f0e4723dfd1d8"
	)
	input := readHex(t, "join_proof_input")
	if len(input) != 55 || hex.EncodeToString(input) != wantInput {
		t.Errorf("input file %x, want %s", input, wantInput)
	}
	if field := readHex(t, "join_proof_key_field"); string(field) != wantField {
		t.Errorf("key field file %q, want %s", field, wantField)
	}
	cookie := [16]byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}
	key := []byte("winbolo-pool-test-key-0001")
	got := JoinProof(key, cookie, 3, "vps-london", 27600)
	if got != wantField || len(got) != JoinProofSize {
		t.Errorf("JoinProof = %s, want %s", got, wantField)
	}
	// Every input changes the proof.
	other := cookie
	other[15]++
	for _, p := range []string{
		JoinProof([]byte("winbolo-pool-test-key-0002"), cookie, 3, "vps-london", 27600),
		JoinProof(key, other, 3, "vps-london", 27600),
		JoinProof(key, cookie, 4, "vps-london", 27600),
		JoinProof(key, cookie, 3, "vps-paris", 27600),
		JoinProof(key, cookie, 3, "vps-london", 27601),
	} {
		if p == wantField {
			t.Error("a changed input gave the same proof")
		}
	}
}
