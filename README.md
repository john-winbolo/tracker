# WinBolo Tracker

The WinBolo tracker's main job today is **NAT traversal**. It keeps NAT mappings alive with keepalive packets and coordinates UDP hole-punching, so players behind home routers can connect to each other's games.

It also keeps the original game list. Game servers register over UDP, and clients fetch the list of live games over TCP or a simple HTTP view. This list is kept for **legacy WinBolo 1.x clients**. Modern game browsers should use [WBN (winbolo.net)](https://winbolo.net), which provides a richer data set.

Future plans for this server include matchmaking and similar features.

## Implementations

This repository contains two implementations of the same wire protocol:

| Directory     | Language | Status |
|---------------|----------|--------|
| `go-tracker/` | Go       | **Current.** This is what the Docker image builds and what runs in production. |
| `tracker/`    | C        | The original implementation (2000). Deprecated and kept for reference; it doesn't receive new features. |

The Go port produces the same bytes as the C tracker on every port, including its formatting quirks, because external consumers scrape the TCP and HTTP output. Keep that in mind before changing any output format.

## Ports

| Port        | Purpose |
|-------------|---------|
| `50000/udp` | Game registration (`INFO_PACKET`), `WBKA` NAT keepalives, NAT hole-punch coordination, and the bot pool |
| `50000/tcp` | Full game list, in text/MOTD format |
| `50001/tcp` | "Interesting" games only: not password-protected, fewer than 6 players, with unclaimed bases (or an open game) |
| `50005/tcp` | Web view of the game list plus tracker statistics, and the bot pool page at `/pool` |

Registrations expire if a server doesn't refresh them within 4 minutes 10 seconds.

### Protocol notes

- **Registration packets.** These come in two sizes. The legacy 76-byte `INFO_PACKET` is accepted from every client version. The 111-byte extended packet is accepted from WinBolo 1.8.8 and later; it adds the human and bot player counts, maximum players, flags, and a map MD5. If an older client sends the extended size, the packet is dropped.
- **Byte order.** Most fields are little-endian because the packet is a packed x86 struct. `StartTime` is the exception and is read big-endian. `ServerPort` is big-endian only for WinBolo 1.1.1–1.1.3.
- **Advertised addresses.** Clients from 1.1.8 onward may advertise a UPnP/NAT-PMP-mapped external address. For older clients, the packet's source address is always used.
- **Hole-punch packets.** These start with a `"WB"` header, use big-endian fields, and have opcodes 153–157.
- **Bot pool packets.** These also start with `"WB"`, use opcodes 246–254 and big-endian fields, and carry the pool protocol version in byte 3. The tracker tests for them before it tests the length of a registration packet, so a pool packet of 76 or 111 bytes is never read as an `INFO_PACKET`. See [Bot pool](#bot-pool).

`go-tracker/internal/proto` is the authoritative reference for the wire format of everything but the bot pool. It contains every encoder and decoder, plus tests. The bot pool packets are described in [docs/BOT_POOL_PROTOCOL.md](docs/BOT_POOL_PROTOCOL.md).

## Building and running

### Docker (recommended)

```bash
docker compose up --build
```

This builds a static Go binary in a multi-stage build and runs it on Alpine as an unprivileged user, with all four ports published.

### Go

Requires Go 1.22 or later.

```bash
cd go-tracker
go build -o tracker ./cmd/tracker
./tracker            # listen on the default ports
./tracker -debug     # verbose logging
./tracker -h         # list all flags
```

| Flag           | Default  | Description |
|----------------|----------|-------------|
| `-udp`         | `:50000` | UDP listen address (registration, keepalive, punch) |
| `-tcp`         | `:50000` | TCP listen address (full game list) |
| `-interesting` | `:50001` | TCP listen address (interesting-games subset) |
| `-http`        | `:50005` | Web view listen address |
| `-bans`        | none     | Bans file: one entry per line, matched as a substring of the server's reverse-DNS name (or its IP address if there is no reverse DNS). A missing file is fine. The bot pool does not use this list. |
| `-pool-keys`   | none     | Bot pool key file (see [Bot pool](#bot-pool)). With no file the pool is off. A file that is given but cannot be read, or holds no valid key, stops the tracker at start. |
| `-pool-max-hosts`   | `64` | Most Bot Hosts registered in the pool at one time |
| `-pool-max-servers` | `64` | Most servers registered in the pool at one time. The list sent to the hosts holds 16; the tracker logs when there are more, and the pool page shows which ones are left out. |
| `-pool-page-auth`   | none | File with the user name and password for the `/pool` page (see [Pool page](#pool-page)). Without it or `TRACKER_POOL_PAGE_AUTH`, only the addresses in `TRACKER_POOL_PAGE_ALLOW` get the page. A file that is given but missing, unreadable, empty or malformed stops the tracker at start. |
| `-debug`       | `false`  | Enable debug logging |

Run the tests:

```bash
cd go-tracker
go test ./...
go vet ./...
```

### C (reference only)

```bash
cd tracker && make
# or from the repo root:
cmake -S . -B build && cmake --build build
```

The C code builds on Linux (epoll, pthreads) and Windows (WSAPoll, Winsock).

## Bot pool

The bot pool lets WinBolo servers run their bots on Bot Hosts on other computers without a fixed list on either side. Each Bot Host and each server registers with the tracker under a shared pool key, and the tracker sends each host the list of servers in the pool. The tracker carries no bot traffic; once a host has the list, the host and the server talk to each other directly. The protocol is described in [docs/BOT_POOL_PROTOCOL.md](docs/BOT_POOL_PROTOCOL.md), and `go-tracker/internal/pool` holds the encoders and decoders.

- **Transport.** UDP on port 50000, opcodes 246–254. A client sends HELLO, answers the tracker's CHALLENGE with a REGISTER that carries a MAC made with the pool key, and gets REGISTERED. After that every packet carries a session id, a sequence number and a MAC made with a session key. Neither side sends the pool key itself.
- **Sessions.** A client sends an UPDATE every 15 seconds. A session with no valid UPDATE for 60 seconds ends. A new registration replaces the old session of the same program. It also replaces a session of the same kind at the same address and port, so a server or a host that was killed and started again is not listed twice. Two Bot Hosts behind one public address must have different listen ports. HELLOs are answered at most 16 times in 10 seconds per address.
- **Pool off.** With no pool keys the tracker answers HELLO, REGISTER, UPDATE and BYE with error 6 ("the tracker has no pool") and drops the other pool packets. The HELLO limit applies here too.

### Key file

One `id key` pair per line. The id is a number from 1 to 255; the key is 16 to 64 bytes of text with no spaces, and is the same text the Bot Hosts and servers are given. Blank lines and lines that start with `#` are skipped. Several ids may be listed, so a new key can be added before the old one is removed.

```
# id key
1 a-long-random-pool-key-of-16-to-64-bytes
```

Make the file readable only by the tracker's user (`chmod 600`). Anyone with the key can register as a host or a server.

This command makes a random key of 48 characters that can be used in a key file and in `.env`:

```bash
openssl rand -hex 24
```

### Pool page

The page is served only when the tracker has a login for it, from `-pool-page-auth <file>` or from `TRACKER_POOL_PAGE_AUTH`, or a list of addresses that need no login (see [Addresses that need no login](#addresses-that-need-no-login)). With neither, `/pool`, `/pool/` and `/pool.json` get the legacy game list output like every other path. The pool itself (the UDP registration) works with or without the page.

The auth file holds one line `user:password`. Blank lines and lines that start with `#` are skipped. The line is split at its first `:`, so the password may contain `:`. Make the file readable only by the tracker's user (`chmod 600`).

```
# pool page login
admin:a-long-random-password-used-nowhere-else
```

The page uses HTTP Basic authentication. Port 50005 is plain HTTP, so the user name and password cross the network unencrypted, and anyone who can read the traffic can read them. Use a long random password that is used nowhere else, or put a reverse proxy with TLS in front of port 50005. Each wrong login is logged with the remote address and counted on the page. A request with no login, which every browser sends first, is not.

After 5 wrong logins from one address, the pool page refuses that address for a minute with status 429, whatever it sends. The legacy output is not affected. Behind a reverse proxy every visitor has the proxy's address, so they share the 5 tries.

With the login, `http://<server>:50005/pool` shows the registered hosts (name, region, address, build, slots, free slots, free CPU, brains, and the host's row for each server it knows) and servers (name, region, address, build, game state, players, bots and where they run, held bots, its own slots, bots over those slots and since when, whether it wants hosts, brains). Bots over its slots are bots the server runs itself because no Bot Host took them. A table lists each host and server pair where the builds differ, or where the server uses a brain the host has no installed copy of. A host that downloads brains is not listed for a brain it lacks when the server sends custom code (`-bothost-code custom`). The counters show registrations, refused registrations by reason, sessions ended by time, and failed logins to the page. `/pool.json` gives the same data as JSON.

Every other path on port 50005 still gets the legacy game list output, byte for byte.

#### Addresses that need no login

`TRACKER_POOL_PAGE_ALLOW` lists the addresses that get `/pool` and `/pool.json` with no user name and password, for example a reporting system that reads the JSON. Entries are IPv4 addresses or ranges, split by commas:

```
TRACKER_POOL_PAGE_ALLOW=203.0.113.5,198.51.100.0/24
```

- Every other address still needs the login. If the tracker has no login, every other address gets the legacy game list output.
- Host names and IPv6 addresses cannot be used: port 50005 takes IPv4 only. A malformed entry, or a range that holds every address, stops the tracker at start.
- The address is the one the connection comes from. Headers such as `X-Forwarded-For` are not read.
- To see which address the tracker sees, run `curl http://<server>:50005/pool.json` on the other computer. The 401 answer names it.
- **Do not list an address that other visitors share.** Behind a reverse proxy every visitor has the proxy's address. Some Docker setups do the same with the Docker network's own address, such as `172.17.0.1`. Listing such an address opens the page to everyone.

### A WinBolo server on the tracker's computer

A WinBolo server or Bot Host that runs on the same computer as the tracker must be given the tracker's public name or address (`-botpool tracker.example.org`), not `127.0.0.1` or `localhost`. The tracker lists a server at the address its packets come from. With `127.0.0.1` that is a local or Docker address, which the Bot Hosts on other computers cannot reach. Check the address shown for the server on the pool page.

### Environment variables

The pool keys and the page login can also be given in environment variables, so a Docker container needs no mounted files.

| Variable | Used when | Form |
|----------|-----------|------|
| `TRACKER_POOL_KEYS` | `-pool-keys` is not given | `id=key` entries split by commas: `1=a-long-random-pool-key` or `1=first-key,2=second-key` |
| `TRACKER_POOL_PAGE_AUTH` | `-pool-page-auth` is not given | `user:password` |
| `TRACKER_POOL_PAGE_ALLOW` | always; it has no flag | IPv4 addresses and ranges split by commas: `203.0.113.5,198.51.100.0/24` |

- The id, key and login rules are the same as for the files. A key given this way cannot contain a comma or a space; a key that has one must go in a key file.
- A variable that is set but malformed stops the tracker at start. An error message names the entry number and never repeats a key or a password.
- In a `.env` file, use only the letters A–Z and a–z, digits, `-` and `_` in keys, user names and passwords. Compose replaces text after a `$` in a value, and takes a `#` after a space as the start of a comment.
- Giving both the flag and the variable for the same thing stops the tracker at start.
- An unset or empty variable is the same as no flag: the pool is off, the page is not served, or no address is let in without the login.

Anyone who can run `docker inspect` on the container, or read the file the variables come from, can read these values.

## Project layout

```
go-tracker/
  cmd/tracker/        entry point: starts all listeners and purges expired games
  internal/proto/     packet encode/decode (no I/O)
  internal/pool/      bot pool: packet codecs, sessions, server list (no I/O)
  internal/registry/  live game set, keyed by (IP, port, start time)
  internal/udp/       registration, keepalive and hole-punch server
  internal/tcp/       game-list servers (ports 50000 and 50001)
  internal/httpsrv/   web view (port 50005)
  internal/bans/      substring ban list
  internal/stats/     counters shown in the TCP MOTD and on the web view
tracker/              original C implementation
docs/                 the bot pool protocol
```

## Deploying

The only thing the server needs is Docker with the Compose plugin. The Go binary is compiled during the image build, so you don't need a Go toolchain on the server.

### First install

```bash
git clone https://github.com/john-winbolo/tracker.git
cd tracker
docker compose up -d --build
```

Open these ports in the server's firewall. Port 50000 must be open for **both** TCP and UDP.

| Port  | Protocol  |
|-------|-----------|
| 50000 | TCP + UDP |
| 50001 | TCP       |
| 50005 | TCP       |

The container restarts automatically, including after a reboot (`restart: unless-stopped`).

### Updating

```bash
cd tracker
git pull
docker compose build      # the old container keeps serving while this runs
docker compose up -d      # replaces the container only if the image changed
docker image prune -f     # optional: remove old, unused images
```

Running `build` before `up` means a failed build leaves the running tracker untouched.

### Checking it's running

```bash
docker compose ps                 # status, including the health check
docker compose logs -f tracker    # follow the logs
nc localhost 50000                # should print the game list
```

The web view is at `http://<server>:50005/`.

### Changing options

The image's entrypoint is the tracker binary, so any command you set in Compose is passed to it as flags. For example, to enable debug logging and use a bans file, add this to the `tracker` service in `docker-compose.yml`:

```yaml
    command: ["-debug", "-bans", "/app/bans.txt"]
    volumes:
      - ./bans.txt:/app/bans.txt:ro
```

Then apply it with `docker compose up -d`.

To turn on the bot pool and its page, put the two values in a file named `.env` next to `docker-compose.yml`:

```
TRACKER_POOL_KEYS=1=a-long-random-pool-key-of-16-to-64-bytes
TRACKER_POOL_PAGE_AUTH=admin:a-long-random-password-used-nowhere-else
```

`docker-compose.yml` passes both variables to the container when they are set, and Compose reads `.env` by itself. Then run `docker compose up -d`. Keep the file private (`chmod 600 .env`). `.env` is in `.gitignore` and `.dockerignore`, so it is not committed and not copied into the image. Do not put quotes around the values, and use only letters, digits, `-` and `_` in the key, the user name and the password. `openssl rand -hex 24` makes a value that fits both. Without the file, or with a variable left out, the pool or the page stays off.

The pool needs no other port: it uses 50000/udp, and its page is on 50005/tcp. The servers and the Bot Hosts are given the key alone, without the `1=` in front. Make `.env` on the server itself. If you copy the project folder to the server, leave `.env` out of the copy, or it replaces the one there.

With `docker run`, give the same two variables with `-e` or `--env-file`.

The other way is to mount the key file and the auth file read-only and name them with flags:

```yaml
    command: ["-pool-keys", "/app/pool-keys.txt", "-pool-page-auth", "/app/pool-page-auth.txt"]
    volumes:
      - ./pool-keys.txt:/app/pool-keys.txt:ro
      - ./pool-page-auth.txt:/app/pool-page-auth.txt:ro
```

The container runs as user id 1000 (`trackeruser`), so that user must be able to read both files: for example `chown 1000 pool-keys.txt pool-page-auth.txt` and `chmod 600 pool-keys.txt pool-page-auth.txt` on the host.

### Without Compose

```bash
docker build -t winbolo-tracker .
docker run -d --name tracker --restart unless-stopped \
  -p 50000:50000/tcp -p 50000:50000/udp \
  -p 50001:50001/tcp -p 50005:50005/tcp \
  winbolo-tracker
```

## License

Copyright (c) 2000–2026 John Morrison and contributors.

This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [LICENSE](LICENSE) file for details.
