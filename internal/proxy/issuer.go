package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"time"
)

var pairingCode = regexp.MustCompile(`^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{12}$`)

type cappedBuffer struct{ buf bytes.Buffer }

func (b *cappedBuffer) Write(data []byte) (int, error) {
	if b.buf.Len()+len(data) > maxAuthBody {
		return 0, errPair
	}
	return b.buf.Write(data)
}

// Explicit arguments, no shell. The endpoint used for the exchange is never
// taken from CLI output or the user-supplied public origin.
func cliIssuer(ctx context.Context, origin string) (string, error) {
	cmd := exec.CommandContext(ctx, "t3", "auth", "pairing", "create", "--ttl", "1m", "--base-url", origin, "--json")
	cmd.WaitDelay = 500 * time.Millisecond
	var stdout cappedBuffer
	cmd.Stdout = &stdout
	if cmd.Run() != nil {
		return "", errPair
	}
	var result struct {
		Credential string `json:"credential"`
	}
	if json.Unmarshal(stdout.buf.Bytes(), &result) != nil || !pairingCode.MatchString(result.Credential) {
		return "", errPair
	}
	return result.Credential, nil
}
