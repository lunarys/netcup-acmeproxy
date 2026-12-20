package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lunarys/netcup-acmeproxy/internal/backend"
	"github.com/lunarys/netcup-acmeproxy/internal/config"
)

const (
	pwA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pwB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	// A valid TXT value: 43 characters of base64url.
	value = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
)

type call struct{ action, fqdn, value string }

type fakeBackend struct {
	mu    sync.Mutex
	calls []call
	err   error
}

func (f *fakeBackend) record(action, fqdn, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{action, fqdn, value})
	return f.err
}

func (f *fakeBackend) Present(_ context.Context, fqdn, value string) error {
	return f.record("present", fqdn, value)
}

func (f *fakeBackend) CleanUp(_ context.Context, fqdn, value string) error {
	return f.record("cleanup", fqdn, value)
}

func (f *fakeBackend) recorded() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

func testClients(t *testing.T) *config.Clients {
	t.Helper()
	c, err := config.ParseClients([]byte(`
clients:
  a: {password: "` + pwA + `", domains: ["*.foo.example.com"]}
  b: {password: "` + pwB + `", domains: ["*.bar.example.com"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type fixture struct {
	handler http.Handler
	backend *fakeBackend
	logs    *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	clients := testClients(t)
	f := &fixture{backend: &fakeBackend{}, logs: &bytes.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	f.handler = New(func() *config.Clients { return clients }, f.backend, logger)
	return f
}

func (f *fixture) do(method, path, user, pass, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func body(fqdn, val string) string {
	return fmt.Sprintf(`{"fqdn":%q,"value":%q}`, fqdn, val)
}

func TestPresentAllowedName(t *testing.T) {
	f := newFixture(t)
	rec := f.do(http.MethodPost, "/present", "a", pwA, body("_acme-challenge.foo.example.com.", value))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	want := []call{{"present", "_acme-challenge.foo.example.com", value}}
	if got := f.backend.recorded(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("backend calls = %v, want %v", got, want)
	}
}

func TestCleanupAllowedName(t *testing.T) {
	f := newFixture(t)
	rec := f.do(http.MethodPost, "/cleanup", "a", pwA, body("_acme-challenge.foo.example.com.", value))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	want := []call{{"cleanup", "_acme-challenge.foo.example.com", value}}
	if got := f.backend.recorded(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("backend calls = %v, want %v", got, want)
	}
}

func TestNameIsNormalisedBeforeBackend(t *testing.T) {
	f := newFixture(t)
	rec := f.do(http.MethodPost, "/present", "a", pwA, body("_ACME-Challenge.FOO.Example.com.", value))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	want := []call{{"present", "_acme-challenge.foo.example.com", value}}
	if got := f.backend.recorded(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("backend calls = %v, want %v", got, want)
	}
}

func TestForbiddenNames(t *testing.T) {
	for _, fqdn := range []string{
		"_acme-challenge.bar.example.com",     // client b's domain
		"_acme-challenge.sub.foo.example.com", // one level below: would unlock *.sub.foo
		"_acme-challenge.a.b.foo.example.com", // two levels below
		"_acme-challenge.example.com",         // parent
		"_acme-challenge.xfoo.example.com",    // suffix without dot
		"_acme-challenge.foo.example.com.evil.org",
	} {
		t.Run(fqdn, func(t *testing.T) {
			f := newFixture(t)
			rec := f.do(http.MethodPost, "/present", "a", pwA, body(fqdn, value))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if calls := f.backend.recorded(); len(calls) != 0 {
				t.Fatalf("backend called: %v", calls)
			}
		})
	}
}

func TestAuthentication(t *testing.T) {
	for name, creds := range map[string][2]string{
		"no credentials":    {"", ""},
		"wrong password":    {"a", pwB},
		"unknown client":    {"c", pwA},
		"other client's pw": {"b", pwA},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.do(http.MethodPost, "/present", creds[0], creds[1], body("_acme-challenge.foo.example.com", value))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Error("missing WWW-Authenticate header")
			}
			if calls := f.backend.recorded(); len(calls) != 0 {
				t.Fatalf("backend called: %v", calls)
			}
		})
	}
}

func TestMalformedRequests(t *testing.T) {
	tests := map[string]string{
		"not json":            `fqdn=x`,
		"empty body":          ``,
		"fqdn missing":        `{"value":"` + value + `"}`,
		"value missing":       `{"fqdn":"_acme-challenge.foo.example.com"}`,
		"value too short":     body("_acme-challenge.foo.example.com", value[:42]),
		"value too long":      body("_acme-challenge.foo.example.com", value+"A"),
		"value not base64url": body("_acme-challenge.foo.example.com", "+"+value[1:]),
		"fqdn without prefix": body("foo.example.com", value),
		"fqdn invalid":        body("_acme-challenge.foo..example.com", value),
		"body over 4 KiB": `{"fqdn":"_acme-challenge.foo.example.com","value":"` + value +
			`","pad":"` + strings.Repeat("x", 4096) + `"}`,
		// Malformed requests are rejected before the permission check, so a
		// 403 always means "valid request, not allowed".
		"bad value for forbidden name": body("_acme-challenge.bar.example.com", "short"),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.do(http.MethodPost, "/present", "a", pwA, b)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if calls := f.backend.recorded(); len(calls) != 0 {
				t.Fatalf("backend called: %v", calls)
			}
		})
	}
}

func TestBackendErrors(t *testing.T) {
	tests := map[string]struct {
		err  error
		want int
	}{
		"provider rejected":    {errors.New("authenticationError: invalid key"), http.StatusBadGateway},
		"provider unavailable": {fmt.Errorf("dial tcp: timeout: %w", backend.ErrUnavailable), http.StatusGatewayTimeout},
	}
	for name, tt := range tests {
		for _, path := range []string{"/present", "/cleanup"} {
			t.Run(name+path, func(t *testing.T) {
				f := newFixture(t)
				f.backend.err = tt.err
				rec := f.do(http.MethodPost, path, "a", pwA, body("_acme-challenge.foo.example.com", value))
				if rec.Code != tt.want {
					t.Fatalf("status = %d, want %d", rec.Code, tt.want)
				}
				b, _ := io.ReadAll(rec.Body)
				if strings.Contains(string(b), "invalid key") || strings.Contains(string(b), "dial tcp") {
					t.Errorf("response body leaks the backend error: %q", b)
				}
			})
		}
	}
}

func TestRoutes(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(http.MethodGet, "/present", "a", pwA, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /present = %d, want 405", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/cleanup", "a", pwA, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /cleanup = %d, want 405", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/other", "a", pwA, ""); rec.Code != http.StatusNotFound {
		t.Errorf("POST /other = %d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/healthz", "", "", ""); rec.Code != http.StatusOK {
		t.Errorf("GET /healthz without auth = %d, want 200", rec.Code)
	}
	if calls := f.backend.recorded(); len(calls) != 0 {
		t.Fatalf("backend called: %v", calls)
	}
}

func TestRequestsAreLoggedWithoutSecrets(t *testing.T) {
	f := newFixture(t)
	f.do(http.MethodPost, "/present", "a", pwA, body("_acme-challenge.foo.example.com", value))
	f.do(http.MethodPost, "/present", "a", pwB, body("_acme-challenge.foo.example.com", value))
	f.do(http.MethodPost, "/cleanup", "a", pwA, body("_acme-challenge.bar.example.com", value))

	logs := f.logs.String()
	for _, want := range []string{
		`"client":"a"`, `"action":"present"`, `"action":"cleanup"`,
		`"fqdn":"_acme-challenge.foo.example.com"`, `"fqdn":"_acme-challenge.bar.example.com"`,
		`"status":200`, `"status":401`, `"status":403`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %s:\n%s", want, logs)
		}
	}
	for _, secret := range []string{pwA, pwB, value} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain secret or TXT value %q at info level:\n%s", secret, logs)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			path := "/present"
			if i%2 == 1 {
				path = "/cleanup"
			}
			rec := f.do(http.MethodPost, path, "a", pwA, body("_acme-challenge.foo.example.com", value))
			if rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}
		})
	}
	wg.Wait()
	if n := len(f.backend.recorded()); n != 20 {
		t.Fatalf("backend calls = %d, want 20", n)
	}
}

func TestClientsAreReadPerRequest(t *testing.T) {
	// The handler must pick up a reloaded client set without restarting.
	first := testClients(t)
	second, err := config.ParseClients([]byte(`
clients:
  c: {password: "` + pwA + `", domains: ["*.foo.example.com"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	current := first
	h := New(func() *config.Clients { return current }, &fakeBackend{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	req := func(user string) int {
		b := strings.NewReader(body("_acme-challenge.foo.example.com", value))
		r := httptest.NewRequest(http.MethodPost, "/present", b)
		r.SetBasicAuth(user, pwA)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	if got := req("c"); got != http.StatusUnauthorized {
		t.Fatalf("before reload: client c = %d, want 401", got)
	}
	current = second
	if got := req("c"); got != http.StatusOK {
		t.Fatalf("after reload: client c = %d, want 200", got)
	}
	if got := req("a"); got != http.StatusUnauthorized {
		t.Fatalf("after reload: removed client a = %d, want 401", got)
	}
}
