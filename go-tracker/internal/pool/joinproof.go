// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// The join proof goes from a Bot Host to a server when the host joins a
// game, and never reaches the tracker. It is here so the tracker and the
// game hold the same test vector for the pool key they share.

const (
	// JoinCookieSize is the size of the cookie a server gives a joining
	// host.
	JoinCookieSize = 16
	// JoinProofSize is the size of the proof text, which fills the key
	// field of the join packet.
	JoinProofSize = 2 * sha256.Size
)

// joinProofInput is the text the proof is made over: "WBPJ", the cookie,
// then the 35 bytes that follow the key field in the join packet (slots 1,
// host name 32 filled with zeros, listen port 2).
func joinProofInput(cookie [JoinCookieSize]byte, slots byte, hostName string, listenPort uint16) []byte {
	var name [MaxNameLen]byte
	copy(name[:], hostName)
	b := make([]byte, 0, 4+JoinCookieSize+1+MaxNameLen+2)
	b = append(b, "WBPJ"...)
	b = append(b, cookie[:]...)
	b = append(b, slots)
	b = append(b, name[:]...)
	return binary.BigEndian.AppendUint16(b, listenPort)
}

// JoinProof shows a server that the joining host holds the pool key. It is
// HMAC-SHA256 with the pool key, as 64 lower-case hex characters.
func JoinProof(poolKey []byte, cookie [JoinCookieSize]byte, slots byte, hostName string, listenPort uint16) string {
	m := hmac.New(sha256.New, poolKey)
	m.Write(joinProofInput(cookie, slots, hostName, listenPort))
	return hex.EncodeToString(m.Sum(nil))
}
