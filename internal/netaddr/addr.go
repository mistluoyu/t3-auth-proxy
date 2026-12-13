// Package netaddr validates addresses used by the listener and HTTP proxy.
package netaddr

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// ValidPort accepts decimal ports from 1 to 65535 without leading zeros.
func ValidPort(s string) bool {
	if s == "" || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return false
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

var nameLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidAuthority checks a host with an optional port, without user information.
func ValidAuthority(s string) bool {
	if len(s) == 0 || len(s) > 259 || strings.ContainsAny(s, "/\\?#%@, \t\r\n") {
		return false
	}
	host := s
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return false
		}
		ip, err := netip.ParseAddr(s[1:end])
		return err == nil && ip.Is6() && (s[end+1:] == "" ||
			(s[end+1] == ':' && ValidPort(s[end+2:])))
	}
	if label, port, hasPort := strings.Cut(s, ":"); hasPort {
		if !ValidPort(port) {
			return false
		}
		host = label
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !nameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// ListenNetwork preserves the address family of an IP literal. Go's generic
// tcp listener can bind both families for 0.0.0.0.
func ListenNetwork(bind string) string {
	host, _, _ := net.SplitHostPort(bind)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			return "tcp4"
		}
		return "tcp6"
	}
	return "tcp"
}
