// Run this file in cmd/mystvpn in a disposable checkout of official tag 0.3.2.
// The vendor's mock backend and fake tunnel runner exercise CLI state, not routing.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mysteriumnetwork/mysteriumvpncli/internal/config"
	"github.com/mysteriumnetwork/mysteriumvpncli/internal/mockserver"
	"github.com/mysteriumnetwork/mysteriumvpncli/internal/state"
)

func TestGatewayMockCLISubprocess(t *testing.T) {
	if os.Getenv("MVG_MOCK_API") == "" {
		return
	}
	cfg := config.Load()
	cfg.APIURL = os.Getenv("MVG_MOCK_API")
	cfg.AuthorizationURL = testAuthorizationURL(t)
	arguments := strings.Split(os.Getenv("MVG_MOCK_COMMAND"), ",")
	result := executeCLI(arguments, cfg, &endToEndTunnelRunner{})
	if result.exitCode != 0 {
		t.Fatalf("%s: %s", arguments[0], result.stderr)
	}
}

func TestGatewayTenIndependentMockSessions(t *testing.T) {
	server := mockserver.New()
	defer server.Close()
	base := t.TempDir()

	command := func(slot int, args ...string) *exec.Cmd {
		home := filepath.Join(base, strconv.Itoa(slot))
		cmd := exec.Command(os.Args[0], "-test.run=^TestGatewayMockCLISubprocess$")
		cmd.Env = append(os.Environ(),
			"MVG_MOCK_API="+server.APIURL(),
			"MVG_MOCK_COMMAND="+strings.Join(args, ","),
			"XDG_CONFIG_HOME="+home,
			"XDG_CACHE_HOME="+filepath.Join(home, "cache"))
		return cmd
	}
	run := func(slot int, args ...string) {
		t.Helper()
		if response, err := command(slot, args...).CombinedOutput(); err != nil {
			t.Fatalf("slot %d %s: %v: %s", slot, args[0], err, response)
		}
	}
	session := func(slot int) state.Session {
		t.Helper()
		path := filepath.Join(base, strconv.Itoa(slot), "mystvpn", "session.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var value state.Session
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	results := make(chan error, 10)
	for slot := 1; slot <= 10; slot++ {
		run(slot, "auth")
		go func(slot int) {
			args := []string{"connect", "--country", "DE", "--ip-type", "residential"}
			if slot%2 == 0 {
				args = []string{"connect", "--country", "US", "--city", "New York", "--ip-type", "residential"}
			}
			if response, err := command(slot, args...).CombinedOutput(); err != nil {
				results <- fmt.Errorf("slot %d: %w: %s", slot, err, response)
				return
			}
			results <- nil
		}(slot)
	}
	for range 10 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}

	keys := map[string]bool{}
	sessions := map[int]state.Session{}
	for slot := 1; slot <= 10; slot++ {
		current := session(slot)
		if current.PublicKey == "" || keys[current.PublicKey] {
			t.Fatalf("slot %d reused an upstream WireGuard key", slot)
		}
		keys[current.PublicKey] = true
		sessions[slot] = current
	}
	run(1, "disconnect")
	run(1, "connect", "--country", "DE", "--city", "berlin", "--ip-type", "residential")
	if restarted := session(1); restarted.SessionID == sessions[1].SessionID || restarted.PublicKey != sessions[1].PublicKey {
		t.Fatal("reconnect did not create a new session with the same slot identity")
	}
	for slot := 2; slot <= 10; slot++ {
		if current := session(slot); current != sessions[slot] {
			t.Fatalf("reconnect changed another slot's session: %d", slot)
		}
	}
	snapshot := server.Snapshot()
	if len(snapshot.ConnectRequests) != 11 || len(snapshot.DisconnectRequests) != 1 ||
		snapshot.DisconnectRequests[0].PublicKey != sessions[1].PublicKey {
		t.Fatal("mock backend did not receive the expected independent lifecycle requests")
	}
}
