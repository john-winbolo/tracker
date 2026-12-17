# Bot pool protocol

Version 1.

A Bot Host is a program that runs bots for WinBolo servers on other computers. The bot pool is the set of Bot Hosts and servers that are registered with one tracker. The tracker sends each host the list of servers in the pool. From there the host and the server talk to each other directly; the tracker carries no bot traffic.

This document describes the packets between a Bot Host or a server and the tracker, and the proof a host gives a server when it joins a game. A **client** here is a Bot Host or a server, never a player's game.

The encoders and decoders are in `go-tracker/internal/pool`. Complete example packets are in `go-tracker/internal/pool/testdata` (see [Test data](#test-data)).

## General

- UDP to the tracker's port 50000, IPv4 only.
- All numbers are big-endian.
- No packet is longer than 1200 bytes. The tracker drops longer ones.
- A server sends from its game port socket. A host sends from its listen socket.
- Every packet starts with a 4-byte header: `'W'`, `'B'`, the opcode, the pool protocol version (1).

| Opcode | Packet | Direction |
| --- | --- | --- |
| 246 | HELLO | client to tracker |
| 247 | CHALLENGE | tracker to client |
| 248 | REGISTER | client to tracker |
| 249 | REGISTERED | tracker to client |
| 250 | UPDATE | client to tracker |
| 251 | UPDATE_ACK | tracker to client |
| 252 | SERVERS | tracker to host |
| 253 | BYE | client to tracker |
| 254 | ERROR | tracker to client |

The opcodes are above every number the game uses for its own packets, because a game socket can receive both kinds.

### Keys, ids and nonces

- **MAC**: the first 16 bytes of HMAC-SHA256.
- **Pool key**: a shared secret, 16 to 64 bytes of text with no white space. The bytes of the text are the key. Every host, every server and the tracker hold it. It is never sent. A program that reads the key from a file removes CR, LF, spaces and tabs from the end.
- **Key id**: one byte, 1 to 255, 1 by default. The tracker can hold several keys, so a new key can be added before the old one is removed.
- **Instance id**: 8 random bytes a client picks at process start, the same for every registration of that process.
- **Client nonce**: 8 new random bytes for every new registration. A second registration with a nonce that was already used gets the old REGISTERED back, or no answer, and its details are not taken.
- **Server start id**: 8 random bytes a server picks at process start. It is not used in any key. A host that sees it change for an address treats the server as restarted.

Nothing is encrypted. Anyone who can read the traffic sees names, addresses and counts.

## Registration

A registration is HELLO, CHALLENGE, REGISTER, REGISTERED. The tracker stores nothing about a client until a REGISTER with a correct MAC.

### HELLO (246), 32 bytes

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 1 | role: 1 host, 2 server |
| 5 | 1 | key id |
| 6 | 8 | client nonce |
| 14 | 18 | zero |

The zero bytes make the HELLO longer than its answer. The tracker takes 32 bytes or more and reads only the first 14.

### CHALLENGE (247), exactly 28 bytes

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 8 | client nonce |
| 12 | 16 | tracker nonce |

The client treats the tracker nonce as opaque bytes. It is valid for 30 to 60 seconds, and only from the same source address and port with the same client nonce, role and key id.

### REGISTER (248)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 1 | role |
| 5 | 1 | key id |
| 6 | 8 | client nonce |
| 14 | 16 | tracker nonce |
| 30 | 2 | body length n |
| 32 | n | body |
| 32+n | 16 | MAC with the pool key over bytes 0 to 32+n-1 |

The packet length must be exactly 48+n.

#### Host body

| Size | Field |
| --- | --- |
| 8 | instance id |
| 3 | build: major, minor, revision |
| 1 | `BOT_HOST_LINK_PROTO` of the build |
| 2 | listen port, 0 when not known |
| 1 | slots |
| 1 | slots ceiling |
| 1 | CPU reserve percent |
| 1 | flags: 0x01 runs official brains only, 0x02 takes brain files from a server, 0x04 may run full-map bots |
| 1 + up to 8 | region: length, text |
| 1 + up to 32 | name: length, text |
| 1 | brain count, at most 12 |
| per brain | name: 1 + up to 64; version: 8; flags: 1 |

Brain flags:

| Bit | Meaning |
| --- | --- |
| 0x01 | the files match the shipped table |
| 0x02 | the brain is in the install folder; clear: in the download cache |
| 0x04 | this build has a shipped table |

A build with no shipped table leaves 0x01 and 0x04 clear. The host lists the brains in its install folder first, then the ones in its download cache, and stops at 12. The version is the same number the server works out for the same files.

The largest host REGISTER is 997 bytes.

#### Server body

| Size | Field |
| --- | --- |
| 8 | instance id |
| 3 | build: major, minor, revision |
| 1 | `BOT_HOST_LINK_PROTO` of the build |
| 2 | game port |
| 1 | advertised address family: 0 = use the source address of this packet, 4 = IPv4; any other value is malformed |
| 4 | advertised address |
| 8 | server start id |
| 1 | flags: 0x01 sends custom brain code (`-bothost-code custom`), 0x02 has a lobby, 0x04 has a password |
| 1 + up to 8 | region: length, text |
| 1 + up to 32 | name: length, text |

With family 0 the listed address is the source address of the REGISTER, and it does not follow a later address change. A server on the same computer as a tracker in Docker can reach the tracker through a Docker address; it must use the tracker's public name or send an advertised address.

#### Rules for both bodies

- A length or a count above its limit makes the body malformed.
- A region or a name with a byte below 0x20, the byte 0x7F, or text that is not valid UTF-8 makes the body malformed. A client that cuts a long name must cut it between characters, not inside one. The rule does not apply to brain names.
- Bytes after the last field are skipped. A later version adds fields at the end.
- A malformed REGISTER gets no answer.

### REGISTERED (249), exactly 47 bytes

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 8 | client nonce |
| 12 | 8 | session id, never 0 |
| 20 | 2 | seconds between UPDATEs (15) |
| 22 | 2 | seconds until a silent session ends (60) |
| 24 | 1 | address family (4) |
| 25 | 4 | the client's address as the tracker sees it |
| 29 | 2 | the client's port as the tracker sees it |
| 31 | 16 | MAC with the pool key over bytes 0 to 30, then the 16 tracker nonce bytes |

Session key: all 32 bytes of HMAC-SHA256(pool key, `"WBPS"`, client nonce 8, tracker nonce 16).

The tracker sends SERVERS to a host directly after REGISTERED.

### What a registration replaces

An accepted REGISTER ends:

- the session with the same instance id and the same role;
- for a server, any other server session with the same listed address and game port;
- for a host, any other host session with the same source address and listen port, unless the port is 0.

The last two cover a program that was stopped without a BYE and started again with a new instance id. The replaced session gets no packet; its next UPDATE is answered with error 3. A replacement is not held back by the limit on hosts or servers. Two hosts behind one address must have different listen ports, or each registration ends the other's session.

A REGISTER whose instance id belongs to a session of the other role is dropped with no answer.

A REGISTER that is sent again gets the same REGISTERED while its session lives, and no answer after that.

## Session packets

UPDATE, UPDATE_ACK, SERVERS and BYE have this form:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 8 | session id |
| 12 | 4 | sequence |
| 16 | 2 | body length n |
| 18 | n | body |
| 18+n | 16 | MAC with the session key over bytes 0 to 18+n-1 |

- The packet length must be exactly 34+n.
- Each direction counts from 1 for each session. The receiver takes only a number above the highest it has taken.
- The tracker uses one counter for UPDATE_ACK and SERVERS together.
- The tracker finds the session by its id. After a valid packet from a new address it sends its answers there.

### UPDATE (250) from a host

| Size | Field |
| --- | --- |
| 1 | free slots |
| 1 | slots in use |
| 1 | free CPU percent, 255 when not known |
| 4 | list version held, 0 for none |
| 1 | row count, at most 16 |
| per row, 11 bytes | family 1, address 4, port 2, state 1 (0 known, 1 announcing, 2 connected), seats 1, ping ms 2 (0xFFFF when not known) |

There is one row for each server the host knows.

### UPDATE (250) from a server

| Size | Field |
| --- | --- |
| 1 | state: 0 lobby, 1 countdown, 2 running, 3 game over |
| 1 | human players |
| 1 | bots in the game |
| 1 | bots that run on the server |
| 1 | bots that run on pool hosts |
| 1 | bots that run on players' computers |
| 1 | bots held |
| 1 | the server's own slots |
| 1 | wants hosts: 0 for no, any other value for yes |
| 1 | brain count, at most 4 |
| per brain | name: 1 + up to 64; version: 8 |

A malformed UPDATE body gets no answer and does not keep the session alive.

### UPDATE_ACK (251), 8-byte body

| Size | Field |
| --- | --- |
| 4 | current list version |
| 1 | hosts in the pool, 255 for 255 or more |
| 1 | servers in the pool, 255 for 255 or more |
| 2 | free slots, summed over the hosts that have sent an UPDATE |

### SERVERS (252)

| Size | Field |
| --- | --- |
| 4 | list version, never 0 |
| 1 | entry count, at most 16 |
| per entry, 24 bytes | family 1 (4), address 4, game port 2, server start id 8, flags 1 (0x01 wants hosts, 0x02 sends custom brain code), region 8 (filled with zeros) |

- Order: servers that want hosts first, then by time of registration. Servers past the first 16 are not sent. The tracker logs when that happens and shows those servers on the pool page.
- The list version goes up when a server registers (also when it replaces a session), says BYE, runs out of time, or changes "wants hosts". After the highest number comes 1.
- The version starts at a random number each time the tracker starts.
- The tracker sends the list after REGISTERED, when the version changes, and when a host's UPDATE names any version other than the current one. The last rule is how a lost SERVERS is sent again.

### BYE (253)

No body, 34 bytes, with a new sequence number. The session ends at once. The tracker sends no answer.

## ERROR (254), exactly 14 bytes, no MAC

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | header |
| 4 | 8 | the client nonce (for HELLO and REGISTER) or the session id (for UPDATE and BYE) |
| 12 | 1 | code |
| 13 | 1 | highest protocol version the tracker knows (1) |

| Code | Meaning |
| --- | --- |
| 1 | protocol version not known |
| 2 | key id not known |
| 3 | session not known |
| 4 | pool full (only after REGISTER) |
| 5 | refused; the tracker does not send this code today |
| 6 | the tracker has no pool (for HELLO, REGISTER, UPDATE and BYE) |

## What the tracker does not answer

- A wrong MAC, a tracker nonce that is old or was made for another address, an old sequence number.
- A malformed packet or body.
- An unknown role.
- A REGISTER whose instance id belongs to a session of the other role.
- A HELLO over the limit of 16 answered per source address in 10 seconds. All hosts and servers behind one address share the limit. It also applies when the pool is off.
- The opcodes that go from the tracker to a client.

## Client rules

The tracker does not enforce these.

**Accepting packets**

- Take pool packets only from the resolved tracker address and port.
- CHALLENGE: the client nonce must be the pending one.
- REGISTERED: check the MAC first, then that the client nonce is the pending one.
- Session packets: check the session id, then the MAC, then the sequence.
- ERROR: bytes 4 to 11 must equal the pending client nonce or the current session id.

**Registering**

- Send HELLO again after 5, 10, 20 and 40 seconds, then every 60 seconds.
- After a CHALLENGE, send REGISTER. Send the same bytes again after 2, 4 and 8 seconds. With no REGISTERED 15 seconds after the CHALLENGE, start again with a new client nonce.
- On REGISTERED: set both sequence counters to 0 and the held list version to 0, and send an UPDATE at once.

**Running**

- Send an UPDATE at the interval REGISTERED gives (15 seconds), and at once when a number in it changes, at most one a second.
- With no UPDATE_ACK for 45 seconds, start a new HELLO and keep the old session until the new REGISTERED.
- Send a change of name, region or brains as a new HELLO and REGISTER with the same instance id.
- Drop a SERVERS for an unknown session id. It can arrive before REGISTERED. The next UPDATE names version 0 and the tracker sends the list again.
- A host removes entries with an address and port it already has (the first one stays) and skips entries whose family is not 4.
- Send BYE once at a normal exit.

**Errors**

- 3: start a new HELLO and keep the old session until REGISTERED.
- 4: try again in 60 seconds.
- 1, 2, 5, 6: log it and try again in 10 minutes.
- Never drop a working session because of an ERROR alone. An ERROR has no MAC, so anyone can send one.

## Join proof

This goes from a Bot Host to a server and never reaches the tracker. It lets a host that has the pool key join a server without a separate join key.

A server answers the first join packet with a 16-byte cookie that is bound to the host's address and port and is valid for a short time. The host sends the join again with the cookie, and with this proof in the 64-byte key field of the join packet:

proof = HMAC-SHA256(pool key, `"WBPJ"`, cookie 16, the 35 bytes that follow the key field)

| Size | Field |
| --- | --- |
| 4 | `"WBPJ"` |
| 16 | cookie, as sent back in the join packet |
| 1 | slots |
| 32 | host name as in the join packet, filled with zeros |
| 2 | listen port |

- The proof is written as 64 lower-case hex characters, which fill the key field.
- The first join, sent before the cookie is known, leaves the key field zero. The host works the proof out again each time it sends the join.
- The server works out the same value from the cookie in the packet and compares all 64 bytes in constant time.

Test vector:

| Input | Value |
| --- | --- |
| pool key | `winbolo-pool-test-key-0001` |
| cookie | `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` |
| slots | 3 |
| host name | `vps-london` |
| listen port | 27600 |
| HMAC input, 55 bytes | `5742504aa0a1a2a3a4a5a6a7a8a9aaabacadaeaf037670732d6c6f6e646f6e000000000000000000000000000000000000000000006bd0` |
| key field text | `7a807c86f4f10b3ce44e36511456d34d8431d8c0d5c60f96cd6f0e4723dfd1d8` |

`JoinProof` in `go-tracker/internal/pool/joinproof.go` computes it.

## Test data

The `.hex` files in `go-tracker/internal/pool/testdata` hold one packet each as hex text, 16 bytes to a line. Lines that start with `#` are comments and give every input: the pool key, the nonces, the addresses and the session key. The game's decoders are tested against copies of the same files.

`join_proof_input.hex` and `join_proof_key_field.hex` are not packets. They hold the HMAC input and the key field text of the join proof vector above.

After a deliberate change to the wire format, write the files again with `go test ./internal/pool -run TestFixtureFiles -update` in `go-tracker`.
