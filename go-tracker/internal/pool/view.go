// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// View is a copy of the pool's state for the /pool page and /pool.json.
type View struct {
	Enabled     bool         `json:"enabled"`
	ListVersion uint32       `json:"list_version"`
	MaxHosts    int          `json:"max_hosts"`
	MaxServers  int          `json:"max_servers"`
	Hosts       []HostView   `json:"hosts"`
	Servers     []ServerView `json:"servers"`
	ListSize    int          `json:"list_size"`        // most servers the list sent to hosts can hold
	NotListed   int          `json:"servers_unlisted"` // servers left out of that list because it is full
	Marks       []Mark       `json:"marks"`
	Counters    CounterView  `json:"counters"`
}

// BrainView is one brain. Version is the 8-byte version as 16 hex digits,
// so a JSON reader does not lose bits of a 64-bit number.
type BrainView struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Installed    *bool  `json:"installed,omitempty"`     // hosts only; false: in the download cache
	MatchesTable *bool  `json:"matches_table,omitempty"` // hosts whose build has a shipped table only
}

// RowView is a host's row for one server.
type RowView struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"` // when the address is a pool server
	State      string `json:"state"`
	Seats      int    `json:"seats"`
	PingMS     *int   `json:"ping_ms"` // null when not known
}

// HostView is one Bot Host.
type HostView struct {
	Session    string   `json:"session"`
	Name       string   `json:"name"`
	Region     string   `json:"region"`
	Address    string   `json:"address"`
	ListenPort int      `json:"listen_port"`
	Build      string   `json:"build"`
	LinkProto  int      `json:"link_proto"`
	Slots      int      `json:"slots"`
	SlotsMax   int      `json:"slots_max"`
	CPUReserve int      `json:"cpu_reserve"`
	Flags      []string `json:"flags"`
	FreeSlots  *int     `json:"free_slots"`   // free below Slots, what a new server sees; null before the first UPDATE
	SlotsInUse *int     `json:"slots_in_use"` // null before the first UPDATE
	// RoomToCeiling is how many more bots the host can run before it reaches
	// its ceiling (the larger of Slots and SlotsMax). Only a server that
	// sent the dynamic slots hello can use slots above Slots. Null before
	// the first UPDATE.
	RoomToCeiling *int        `json:"room_to_ceiling"`
	FreeCPU       *int        `json:"free_cpu"`     // null when not known
	HeldList      *uint32     `json:"list_version"` // the list version the host holds; null before the first UPDATE
	Brains        []BrainView `json:"brains"`
	Rows          []RowView   `json:"rows"`
	Registered    time.Time   `json:"registered"`
	LastUpdate    time.Time   `json:"last_update"`
}

// ServerView is one server.
type ServerView struct {
	Session     string      `json:"session"`
	Name        string      `json:"name"`
	Region      string      `json:"region"`
	Address     string      `json:"address"` // the address in the server list, with the game port
	Source      string      `json:"source"`  // where its pool packets come from
	Listed      bool        `json:"listed"`  // in the list sent to hosts; false when the list is full
	Build       string      `json:"build"`
	LinkProto   int         `json:"link_proto"`
	Flags       []string    `json:"flags"`
	Updated     bool        `json:"updated"` // false before the first UPDATE; the fields below are then zero
	State       string      `json:"state"`
	Humans      int         `json:"humans"`
	Bots        int         `json:"bots"`
	BotsServer  int         `json:"bots_on_server"`
	BotsPool    int         `json:"bots_on_pool_hosts"`
	BotsPlayers int         `json:"bots_on_players"`
	BotsHeld    int         `json:"bots_held"`
	OwnSlots    int         `json:"own_slots"`
	OverSlots   int         `json:"bots_over_slots"`  // bots on the server past its own slots: no Bot Host took them
	OverSince   *time.Time  `json:"over_slots_since"` // when that began; null while it is 0
	WantsHosts  bool        `json:"wants_hosts"`
	Brains      []BrainView `json:"brains"`
	Registered  time.Time   `json:"registered"`
	LastUpdate  time.Time   `json:"last_update"`
}

// Mark is a host and server pair where the host cannot run the server's
// bots as they are: the builds differ, or the server uses a brain the host
// has no installed copy of and would not download.
type Mark struct {
	Host          string   `json:"host"`   // host session id
	Server        string   `json:"server"` // server session id
	HostName      string   `json:"host_name"`
	ServerName    string   `json:"server_name"`
	BuildsDiffer  bool     `json:"builds_differ"`
	MissingBrains []string `json:"missing_brains"` // "name version" of each such brain
}

// CounterView is Counters for JSON.
type CounterView struct {
	Registrations uint64            `json:"registrations"`
	Refused       map[string]uint64 `json:"refused"`
	HellosLimited uint64            `json:"hellos_rate_limited"`
	EndedByTime   uint64            `json:"sessions_ended_by_time"`
	EndedByBye    uint64            `json:"sessions_ended_by_bye"`
	Replaced      uint64            `json:"sessions_replaced"`
	SessionBadMAC uint64            `json:"session_packets_bad_mac"`
	OldSequence   uint64            `json:"session_packets_old_sequence"`
	UnknownID     uint64            `json:"session_packets_unknown_session"`
	// PageLoginFailures is filled in by the HTTP server, which does the
	// login check for the pool page.
	PageLoginFailures uint64 `json:"page_login_failures"`
}

// Snapshot returns a copy of the pool's state. Sessions that have run out
// of time but are not yet purged are left out. It changes nothing.
func (p *Pool) Snapshot(now time.Time) View {
	p.mu.Lock()
	defer p.mu.Unlock()

	v := View{
		Enabled:     p.Enabled(),
		ListVersion: p.version,
		MaxHosts:    p.maxHosts,
		MaxServers:  p.maxServers,
		Hosts:       []HostView{},
		Servers:     []ServerView{},
		ListSize:    MaxServerEntries,
		Marks:       []Mark{},
	}
	c := p.counters
	v.Counters = CounterView{
		Registrations: c.Registrations,
		Refused:       make(map[string]uint64, len(c.Refused)),
		HellosLimited: c.HellosLimited,
		EndedByTime:   c.EndedByTime,
		EndedByBye:    c.EndedByBye,
		Replaced:      c.Replaced,
		SessionBadMAC: c.SessionBadMAC,
		OldSequence:   c.OldSequence,
		UnknownID:     c.UnknownID,
	}
	for k, n := range c.Refused {
		v.Counters.Refused[k] = n
	}

	var sessions []*session
	for _, s := range p.sortedLocked() {
		if now.Sub(s.lastUpdate) <= Timeout {
			sessions = append(sessions, s)
		}
	}
	serverByAddr := make(map[netip.AddrPort]string)
	for _, s := range sessions {
		if s.role == RoleServer {
			serverByAddr[netip.AddrPortFrom(netip.AddrFrom4(s.serverAddr()), s.server.GamePort)] = s.server.Name
		}
	}

	listed := make(map[uint64]bool)
	for _, s := range listedServers(sessions) {
		listed[s.id] = true
	}

	var hosts, servers []*session
	for _, s := range sessions {
		if s.role == RoleHost {
			hosts = append(hosts, s)
			v.Hosts = append(v.Hosts, hostView(s, serverByAddr))
		} else {
			servers = append(servers, s)
			sv := serverView(s)
			sv.Listed = listed[s.id]
			if !sv.Listed {
				v.NotListed++
			}
			v.Servers = append(v.Servers, sv)
		}
	}

	for _, h := range hosts {
		for _, sv := range servers {
			if m, ok := markFor(h, sv); ok {
				v.Marks = append(v.Marks, m)
			}
		}
	}
	return v
}

// markFor compares the builds and the brains of a host and a server. A host
// that is not official-only downloads what it lacks from a server that sends
// custom code, so a missing brain is no fault there. In every other case the
// host must have the brain in its install folder with the same version; a
// copy in its download cache is not used.
func markFor(h, sv *session) (Mark, bool) {
	m := Mark{
		Host:          hexID(h.id),
		Server:        hexID(sv.id),
		HostName:      h.host.Name,
		ServerName:    sv.server.Name,
		BuildsDiffer:  h.host.Build != sv.server.Build,
		MissingBrains: []string{},
	}
	downloads := sv.server.Flags&ServerFlagCustomCode != 0 && h.host.Flags&HostFlagOfficialOnly == 0
	if sv.srvUpd != nil && !downloads {
		for _, want := range sv.srvUpd.Brains {
			found := false
			for _, have := range h.host.Brains {
				if have.Name == want.Name && have.Version == want.Version && have.Flags&BrainFlagInstalled != 0 {
					found = true
					break
				}
			}
			if !found {
				m.MissingBrains = append(m.MissingBrains, fmt.Sprintf("%s %016x", want.Name, want.Version))
			}
		}
	}
	return m, m.BuildsDiffer || len(m.MissingBrains) > 0
}

func buildString(b [3]byte) string { return fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2]) }

func intp(v int) *int { return &v }

func hostView(s *session, serverByAddr map[netip.AddrPort]string) HostView {
	d := s.host
	hv := HostView{
		Session:    hexID(s.id),
		Name:       d.Name,
		Region:     d.Region,
		Address:    s.addr.String(),
		ListenPort: int(d.ListenPort),
		Build:      buildString(d.Build),
		LinkProto:  int(d.LinkProto),
		Slots:      int(d.Slots),
		SlotsMax:   int(d.SlotsMax),
		CPUReserve: int(d.CPUReserve),
		Flags:      []string{},
		Brains:     []BrainView{},
		Rows:       []RowView{},
		Registered: s.registeredAt,
		LastUpdate: s.lastUpdate,
	}
	if d.Flags&HostFlagOfficialOnly != 0 {
		hv.Flags = append(hv.Flags, "official brains only")
	}
	if d.Flags&HostFlagBrainsFromSrv != 0 {
		hv.Flags = append(hv.Flags, "takes brain files from a server")
	}
	if d.Flags&HostFlagFullMap != 0 {
		hv.Flags = append(hv.Flags, "may run full-map bots")
	}
	for _, br := range d.Brains {
		installed := br.Flags&BrainFlagInstalled != 0
		bv := BrainView{Name: br.Name, Version: fmt.Sprintf("%016x", br.Version), Installed: &installed}
		if br.Flags&BrainFlagHasTable != 0 {
			match := br.Flags&BrainFlagMatchesTable != 0
			bv.MatchesTable = &match
		}
		hv.Brains = append(hv.Brains, bv)
	}
	if u := s.hostUpd; u != nil {
		hv.FreeSlots = intp(int(u.FreeSlots))
		hv.SlotsInUse = intp(int(u.SlotsInUse))
		hv.RoomToCeiling = intp(max(0, max(int(d.Slots), int(d.SlotsMax))-int(u.SlotsInUse)))
		if u.FreeCPU != 255 {
			hv.FreeCPU = intp(int(u.FreeCPU))
		}
		lv := u.ListVersion
		hv.HeldList = &lv
		for _, row := range u.Rows {
			rv := RowView{State: rowState(row.State), Seats: int(row.Seats)}
			if row.Family == FamilyIPv4 {
				ap := netip.AddrPortFrom(netip.AddrFrom4(row.Addr), row.Port)
				rv.Address = ap.String()
				rv.ServerName = serverByAddr[ap]
			} else {
				rv.Address = fmt.Sprintf("family %d", row.Family)
			}
			if row.PingMS != PingUnknown {
				rv.PingMS = intp(int(row.PingMS))
			}
			hv.Rows = append(hv.Rows, rv)
		}
	}
	return hv
}

func serverView(s *session) ServerView {
	d := s.server
	sv := ServerView{
		Session:    hexID(s.id),
		Name:       d.Name,
		Region:     d.Region,
		Address:    netip.AddrPortFrom(netip.AddrFrom4(s.serverAddr()), d.GamePort).String(),
		Source:     s.addr.String(),
		Build:      buildString(d.Build),
		LinkProto:  int(d.LinkProto),
		Flags:      []string{},
		Brains:     []BrainView{},
		Registered: s.registeredAt,
		LastUpdate: s.lastUpdate,
	}
	if d.Flags&ServerFlagCustomCode != 0 {
		sv.Flags = append(sv.Flags, "bothost-code custom")
	}
	if d.Flags&ServerFlagLobby != 0 {
		sv.Flags = append(sv.Flags, "lobby")
	}
	if d.Flags&ServerFlagPassword != 0 {
		sv.Flags = append(sv.Flags, "password")
	}
	if u := s.srvUpd; u != nil {
		sv.Updated = true
		sv.State = gameState(u.State)
		sv.Humans = int(u.Humans)
		sv.Bots = int(u.Bots)
		sv.BotsServer = int(u.BotsLocal)
		sv.BotsPool = int(u.BotsPool)
		sv.BotsPlayers = int(u.BotsPlayers)
		sv.BotsHeld = int(u.BotsHeld)
		sv.OwnSlots = int(u.OwnSlots)
		sv.OverSlots = u.BotsOverSlots()
		if !s.overSince.IsZero() {
			since := s.overSince
			sv.OverSince = &since
		}
		sv.WantsHosts = u.WantsHosts
		for _, br := range u.Brains {
			sv.Brains = append(sv.Brains, BrainView{Name: br.Name, Version: fmt.Sprintf("%016x", br.Version)})
		}
	}
	return sv
}

func rowState(s byte) string {
	switch s {
	case RowKnown:
		return "known"
	case RowAnnouncing:
		return "announcing"
	case RowConnected:
		return "connected"
	}
	return fmt.Sprintf("state %d", s)
}

func gameState(s byte) string {
	switch s {
	case StateLobby:
		return "lobby"
	case StateCountdown:
		return "countdown"
	case StateRunning:
		return "running"
	case StateGameOver:
		return "game over"
	}
	return fmt.Sprintf("state %d", s)
}

// sortedKeys returns m's keys in order, for stable page output.
func sortedKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// SortedRefused returns the refusal reasons of c in order.
func (c CounterView) SortedRefused() []string { return sortedKeys(c.Refused) }
