// SPDX-License-Identifier: GPL-3.0-or-later

package httpsrv

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// AllowList is the addresses that get the pool page with no login. A nil or
// empty list holds no address.
type AllowList []netip.Prefix

// ParseAllowList reads IPv4 addresses and ranges split by commas, such as
// "203.0.113.5, 198.51.100.0/24". Spaces around an entry are removed. Port
// 50005 listens on IPv4 only, so an IPv6 address would never match and is
// an error, as is a range that holds every address.
func ParseAllowList(text string) (AllowList, error) {
	var list AllowList
	for i, entry := range strings.Split(text, ",") {
		entry = strings.TrimSpace(entry)
		p, err := parseAllowEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("entry %d (%q): %w", i+1, entry, err)
		}
		list = append(list, p)
	}
	return list, nil
}

func parseAllowEntry(entry string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(entry, "/") {
		var err error
		if p, err = netip.ParsePrefix(entry); err != nil {
			return p, errors.New("want a range such as 198.51.100.0/24")
		}
	} else {
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return p, errors.New("want an IPv4 address such as 203.0.113.5")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.Addr().Is4() {
		return p, errors.New("only IPv4 addresses can be used")
	}
	if p.Bits() == 0 {
		return p, errors.New("this range holds every address")
	}
	return p.Masked(), nil
}

// Allows reports whether addr, an IP address without a port, is in the list.
func (l AllowList) Allows(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range l {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// String gives the list as text for the log.
func (l AllowList) String() string {
	s := make([]string, len(l))
	for i, p := range l {
		if p.IsSingleIP() {
			s[i] = p.Addr().String()
		} else {
			s[i] = p.String()
		}
	}
	return strings.Join(s, ",")
}
