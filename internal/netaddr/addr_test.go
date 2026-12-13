package netaddr

import "testing"

func TestBindFamily(t *testing.T) {
	for addr, want := range map[string]string{"0.0.0.0:3773": "tcp4", "127.0.0.1:3773": "tcp4", "[::]:3773": "tcp6", "localhost:3773": "tcp"} {
		if got := ListenNetwork(addr); got != want {
			t.Errorf("ListenNetwork(%s) = %s, want %s", addr, got, want)
		}
	}
}
