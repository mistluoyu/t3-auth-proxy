package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	for _, input := range []string{`bind="0.0.0.0:3773"
upstream="http://127.0.0.1:3774" # comment`, `upstream = "http://[::1]:3774/"
bind = "[::1]:3773"`} {
		if _, err := Read(strings.NewReader(input)); err != nil {
			t.Fatal(err)
		}
	}
	for _, upstream := range []string{"http://localhost:3774", "https://127.0.0.1:3774", "http://0.0.0.0:3774", "http://127.0.0.1:3773", "http://a@127.0.0.1:3774", "http://127.0.0.1:3774/path", "http://127.0.0.1:3774?", "http://127.0.0.1:3774#"} {
		if _, err := Read(strings.NewReader(fmt.Sprintf("bind = \"127.0.0.1:3773\"\nupstream = %q", upstream))); err == nil {
			t.Errorf("bad upstream accepted %q", upstream)
		}
	}
}
