package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"github.com/lunarys/netcup-acmeproxy/internal/netcup"
)

const (
	testPassword = "0123456789abcdef0123456789abcdef"
	testValue    = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
)

// stubAPI owns example.com and records added challenges. It keeps the wiring
// test off the network.
type stubAPI struct {
	mu    sync.Mutex
	added []string
	key   string
}

func (s *stubAPI) ResolveDomain(_ context.Context, _ string) (*rest.Domain, error) {
	return &rest.Domain{Id: 1, Fqdn: "example.com", IsDnsManaged: true}, nil
}

func (s *stubAPI) AddAcmeChallenge(_ context.Context, _ int, scope, value string) ([]rest.AcmeChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.added = append(s.added, scope+"="+value)
	return nil, nil
}

func (s *stubAPI) DeleteAcmeChallenge(context.Context, int, string, string) error { return nil }

type started struct {
	addr string
	err  chan error
	stop context.CancelFunc
}

// stubFactory returns an API factory that hands out api and records the key.
func stubFactory(api *stubAPI) func(string) netcup.API {
	return func(key string) netcup.API {
		api.mu.Lock()
		api.key = key
		api.mu.Unlock()
		return api
	}
}

func startRun(t *testing.T, vars map[string]string, newAPI func(string) netcup.API) *started {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	s := &started{err: make(chan error, 1), stop: cancel}
	go func() {
		s.err <- run(ctx, func(k string) string { return vars[k] }, io.Discard, newAPI, func(addr string) { ready <- addr })
	}()
	select {
	case s.addr = <-ready:
	case err := <-s.err:
		t.Fatalf("run exited before listening: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("run did not start listening")
	}
	t.Cleanup(cancel)
	return s
}

func writeClients(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validClients = "clients:\n  a: {password: \"" + testPassword + "\", domains: [\"*.foo.example.com\"]}\n"

func baseEnv(clientsFile string) map[string]string {
	return map[string]string{
		"LISTEN_ADDR":    "127.0.0.1:0",
		"NETCUP_API_KEY": "test-key",
		"CLIENTS_FILE":   clientsFile,
	}
}

func TestRunServesRequestsAndShutsDown(t *testing.T) {
	api := &stubAPI{}
	s := startRun(t, baseEnv(writeClients(t, validClients)), stubFactory(api))

	resp, err := http.Get("http://" + s.addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, "http://"+s.addr+"/present",
		strings.NewReader(`{"fqdn":"_acme-challenge.foo.example.com.","value":"`+testValue+`"}`))
	req.SetBasicAuth("a", testPassword)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/present = %d, want 200", resp.StatusCode)
	}
	api.mu.Lock()
	added, key := strings.Join(api.added, ","), api.key
	api.mu.Unlock()
	if added != "foo="+testValue {
		t.Fatalf("added challenges = %q, want foo=<value>", added)
	}
	if key != "test-key" {
		t.Fatalf("API created with key %q, want test-key", key)
	}

	s.stop()
	select {
	case err := <-s.err:
		if err != nil {
			t.Fatalf("run returned %v after shutdown, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return after shutdown")
	}
}

func TestRunFailsOnBadConfiguration(t *testing.T) {
	tests := map[string]map[string]string{
		"missing api key":      {"LISTEN_ADDR": "127.0.0.1:0", "CLIENTS_FILE": writeClients(t, validClients)},
		"invalid clients file": baseEnv(writeClients(t, "clients: {}")),
		"missing clients file": baseEnv(filepath.Join(t.TempDir(), "nope.yaml")),
	}
	for name, vars := range tests {
		t.Run(name, func(t *testing.T) {
			newAPI := func(string) netcup.API { return &stubAPI{} }
			err := run(context.Background(), func(k string) string { return vars[k] }, io.Discard, newAPI, func(string) {
				t.Error("server started despite bad configuration")
			})
			if err == nil {
				t.Fatal("run returned nil, want error")
			}
		})
	}
}

func TestRunExitsWhenClientsFileStaysInvalid(t *testing.T) {
	old := pollInterval
	pollInterval = 20 * time.Millisecond
	t.Cleanup(func() { pollInterval = old })

	path := writeClients(t, validClients)
	s := startRun(t, baseEnv(path), stubFactory(&stubAPI{}))
	if err := os.WriteFile(path, []byte("clients: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-s.err:
		if err == nil {
			t.Fatal("run returned nil, want error for the invalid clients file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run kept running with an invalid clients file")
	}
}
