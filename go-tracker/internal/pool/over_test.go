// SPDX-License-Identifier: GPL-3.0-or-later

package pool

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBotsOverSlots(t *testing.T) {
	p := newTestPool(t, nil)
	s := newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(1, "srv", 0))
	s.register(fxTime)
	at := func(sec int) time.Time { return fxTime.Add(time.Duration(sec) * time.Second) }
	update := func(sec int, local, pool, own byte) {
		t.Helper()
		s.session(OpUpdate, EncodeServerUpdate(ServerUpdate{State: StateRunning, Bots: local + pool,
			BotsLocal: local, BotsPool: pool, OwnSlots: own}), at(sec))
	}
	check := func(sec, over, since int) {
		t.Helper()
		v := p.Snapshot(at(sec))
		if len(v.Servers) != 1 {
			t.Fatalf("at %d s: %d servers", sec, len(v.Servers))
		}
		sv := v.Servers[0]
		if sv.OverSlots != over {
			t.Errorf("at %d s: %d bots over the slots, want %d", sec, sv.OverSlots, over)
		}
		switch {
		case over == 0 && sv.OverSince != nil:
			t.Errorf("at %d s: since %v with none over", sec, sv.OverSince)
		case over > 0 && (sv.OverSince == nil || !sv.OverSince.Equal(at(since))):
			t.Errorf("at %d s: since %v, want %v", sec, sv.OverSince, at(since))
		}
	}

	check(0, 0, 0) // no UPDATE yet
	update(1, 2, 3, 4)
	check(1, 0, 0) // under its slots
	update(2, 4, 0, 4)
	check(2, 0, 0) // full, not over
	update(10, 6, 0, 4)
	check(10, 2, 10)
	update(20, 5, 1, 4)
	check(20, 1, 10) // the number changes, the time stays
	update(30, 4, 2, 4)
	check(30, 0, 0)
	update(40, 3, 0, 0) // a server with no slots of its own
	check(40, 3, 40)

	// The same program registers again: the time goes on, and is not shown
	// before the new session's first UPDATE.
	s.register(at(45))
	check(45, 0, 0)
	update(46, 3, 0, 0)
	check(46, 3, 40)

	// A restarted server (a new instance id) starts again.
	s = newClient(t, p, RoleServer, "192.0.2.2:2000", serverBody(2, "srv", 0))
	s.register(at(50))
	update(51, 1, 0, 0)
	check(51, 1, 51)

	b, err := json.Marshal(p.Snapshot(at(51)))
	if err != nil || !strings.Contains(string(b), `"bots_over_slots":1,"over_slots_since":"`) {
		t.Errorf("JSON: %v %s", err, b)
	}
	update(52, 0, 1, 0)
	b, _ = json.Marshal(p.Snapshot(at(52)))
	if !strings.Contains(string(b), `"bots_over_slots":0,"over_slots_since":null`) {
		t.Errorf("JSON: %s", b)
	}
}
