// Package config reads and validates the proxy's two configuration settings.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/mistluoyu/t3-auth-proxy/internal/netaddr"
)

// Config specifies the listener address and the fixed T3 origin.
type Config struct {
	Bind     string
	Upstream *url.URL
}

// The configuration is deliberately limited to two TOML basic string assignments.
var assignment = regexp.MustCompile(`^([a-z]+)[ \t]*=[ \t]*"([^"\\[:cntrl:]]+)"[ \t]*(?:#.*)?$`)

// Read returns only fixed messages and line numbers on invalid input.
func Read(r io.Reader) (Config, error) {
	values := map[string]string{}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 1024), 4096)
	for line := 1; s.Scan(); line++ {
		text := strings.TrimSpace(s.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		m := assignment.FindStringSubmatch(text)
		if m == nil || (m[1] != "bind" && m[1] != "upstream") || values[m[1]] != "" {
			return Config{}, fmt.Errorf("invalid configuration assignment at line %d", line)
		}
		values[m[1]] = m[2]
	}
	if s.Err() != nil {
		return Config{}, errors.New("could not read proxy configuration")
	}
	bind := values["bind"]
	_, port, err := net.SplitHostPort(bind)
	if err != nil || !netaddr.ValidPort(port) || !netaddr.ValidAuthority(bind) {
		return Config{}, errors.New("bind must be an explicit host:port")
	}
	u, err := url.Parse(values["upstream"])
	if err != nil || u.Scheme != "http" || !netaddr.ValidAuthority(u.Host) || !netaddr.ValidPort(u.Port()) ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery ||
		u.RawQuery != "" || u.Fragment != "" || strings.Contains(values["upstream"], "#") {
		return Config{}, errors.New("upstream must be an HTTP loopback origin with an explicit port")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() {
		return Config{}, errors.New("upstream must use a loopback IP literal")
	}
	if port == u.Port() {
		return Config{}, errors.New("upstream and bind must use different ports")
	}
	u.Path = ""
	return Config{Bind: bind, Upstream: u}, nil
}
