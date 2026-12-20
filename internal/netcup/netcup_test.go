package netcup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"github.com/lunarys/netcup-acmeproxy/internal/backend"
)

const value = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"

type apiCall struct {
	method   string
	domainID int
	scope    string
	value    string
}

// fakeAPI stands in for the netcup REST client. It owns the zones in
// domains; errors can be injected per method.
type fakeAPI struct {
	mu         sync.Mutex
	domains    map[string]rest.Domain
	calls      []apiCall
	resolveErr error
	addErr     error
	deleteErr  error
	block      bool // block until the context is done
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{domains: map[string]rest.Domain{
		"example.com": {Id: 42, Fqdn: "example.com", IsDnsManaged: true},
		"legacy.org":  {Id: 7, Fqdn: "legacy.org", IsDnsManaged: false},
	}}
}

func (f *fakeAPI) wait(ctx context.Context) error {
	if f.block {
		<-ctx.Done()
		return &url.Error{Op: "Post", URL: "https://api.netcup.com/v1", Err: ctx.Err()}
	}
	return nil
}

func apiError(method, code string) error {
	return &rest.APIError{Method: method, Path: "domain", Errors: []rest.Message{{Code: code}}}
}

func notFound() error { return apiError(http.MethodGet, rest.CodeResourceDoesNotExist) }

func (f *fakeAPI) ResolveDomain(ctx context.Context, name string) (*rest.Domain, error) {
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	if f.resolveErr != nil {
		return nil, f.resolveErr
	}
	name = strings.TrimSuffix(name, ".")
	for zone, d := range f.domains {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return &d, nil
		}
	}
	return nil, notFound()
}

func (f *fakeAPI) AddAcmeChallenge(
	ctx context.Context, domainID int, scope, value string,
) ([]rest.AcmeChallenge, error) {
	f.mu.Lock()
	f.calls = append(f.calls, apiCall{"add", domainID, scope, value})
	f.mu.Unlock()
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	if f.addErr != nil {
		return nil, f.addErr
	}
	return []rest.AcmeChallenge{{Scope: scope, Value: value}}, nil
}

func (f *fakeAPI) DeleteAcmeChallenge(ctx context.Context, domainID int, scope, value string) error {
	f.mu.Lock()
	f.calls = append(f.calls, apiCall{"delete", domainID, scope, value})
	f.mu.Unlock()
	if err := f.wait(ctx); err != nil {
		return err
	}
	return f.deleteErr
}

func (f *fakeAPI) recorded() []apiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]apiCall(nil), f.calls...)
}

func newBackend(api *fakeAPI) *Backend {
	return New(func() (API, error) { return api, nil }, time.Second)
}

func TestPresentAddsChallengeInTheOwningZone(t *testing.T) {
	tests := []struct {
		fqdn string
		want apiCall
	}{
		{"_acme-challenge.sub.foo.example.com", apiCall{"add", 42, "sub.foo", value}},
		{"_acme-challenge.foo.example.com", apiCall{"add", 42, "foo", value}},
		{"_acme-challenge.example.com", apiCall{"add", 42, "@", value}},
	}
	for _, tt := range tests {
		t.Run(tt.fqdn, func(t *testing.T) {
			api := newFakeAPI()
			if err := newBackend(api).Present(context.Background(), tt.fqdn, value); err != nil {
				t.Fatalf("Present: %v", err)
			}
			if got := api.recorded(); fmt.Sprint(got) != fmt.Sprint([]apiCall{tt.want}) {
				t.Fatalf("API calls = %v, want %v", got, []apiCall{tt.want})
			}
		})
	}
}

func TestCleanUpDeletesOnlyTheGivenValue(t *testing.T) {
	api := newFakeAPI()
	if err := newBackend(api).CleanUp(context.Background(), "_acme-challenge.sub.foo.example.com", value); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	want := []apiCall{{"delete", 42, "sub.foo", value}}
	if got := api.recorded(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("API calls = %v, want %v", got, want)
	}
}

func TestCleanUpOfMissingValueSucceeds(t *testing.T) {
	api := newFakeAPI()
	api.deleteErr = apiError(http.MethodDelete, rest.CodeResourceDoesNotExist)
	if err := newBackend(api).CleanUp(context.Background(), "_acme-challenge.foo.example.com", value); err != nil {
		t.Fatalf("CleanUp of a missing value = %v, want nil", err)
	}
}

func TestErrorClassification(t *testing.T) {
	authErr := apiError(http.MethodGet, rest.CodeAuthenticationError)
	validationErr := apiError(http.MethodPost, rest.CodeValidationError)
	const name = "_acme-challenge.foo.example.com"
	connErr := &url.Error{Op: "Post", URL: "https://api.netcup.com/v1", Err: errors.New("connection refused")}

	type op func(b *Backend, fqdn string) error
	present := func(b *Backend, fqdn string) error { return b.Present(context.Background(), fqdn, value) }
	cleanup := func(b *Backend, fqdn string) error { return b.CleanUp(context.Background(), fqdn, value) }

	tests := []struct {
		name            string
		setup           func(*fakeAPI)
		fqdn            string
		op              op
		wantUnavailable bool
	}{
		{"zone not in account", func(*fakeAPI) {}, "_acme-challenge.foo.other.net", present, false},
		{"zone not in account on cleanup", func(*fakeAPI) {}, "_acme-challenge.foo.other.net", cleanup, false},
		{"zone not on CloudDNS", func(*fakeAPI) {}, "_acme-challenge.foo.legacy.org", present, false},
		{"api key rejected", func(f *fakeAPI) { f.resolveErr = authErr }, name, present, false},
		{"validation error on add", func(f *fakeAPI) { f.addErr = validationErr }, name, present, false},
		{"api key rejected on delete", func(f *fakeAPI) { f.deleteErr = authErr }, name, cleanup, false},
		{"connection failure on resolve", func(f *fakeAPI) { f.resolveErr = connErr }, name, present, true},
		{"connection failure on add", func(f *fakeAPI) { f.addErr = connErr }, name, present, true},
		{"connection failure on delete", func(f *fakeAPI) { f.deleteErr = connErr }, name, cleanup, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := newFakeAPI()
			tt.setup(api)
			err := tt.op(newBackend(api), tt.fqdn)
			if err == nil {
				t.Fatal("got nil error")
			}
			if got := errors.Is(err, backend.ErrUnavailable); got != tt.wantUnavailable {
				t.Fatalf("errors.Is(err, ErrUnavailable) = %v, want %v (err: %v)", got, tt.wantUnavailable, err)
			}
		})
	}
}

func TestNoChallengeWrittenOutsideCloudDNS(t *testing.T) {
	api := newFakeAPI()
	_ = newBackend(api).Present(context.Background(), "_acme-challenge.foo.legacy.org", value)
	if calls := api.recorded(); len(calls) != 0 {
		t.Fatalf("API calls = %v, want none", calls)
	}
}

func TestTimeoutIsUnavailable(t *testing.T) {
	api := newFakeAPI()
	api.block = true
	b := New(func() (API, error) { return api, nil }, 50*time.Millisecond)

	start := time.Now()
	err := b.Present(context.Background(), "_acme-challenge.foo.example.com", value)
	if !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Present took %v, want it bounded by the 50ms timeout", d)
	}
}

func TestAPIFactoryErrorIsNotUnavailable(t *testing.T) {
	// The API key is read on every operation; an unreadable key is a
	// configuration error, not a transient one.
	b := New(func() (API, error) { return nil, errors.New("read key file: no such file") }, time.Second)
	err := b.Present(context.Background(), "_acme-challenge.foo.example.com", value)
	if err == nil || errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("err = %v, want a non-unavailable error", err)
	}
}

func TestAPIIsCreatedPerOperation(t *testing.T) {
	api := newFakeAPI()
	n := 0
	b := New(func() (API, error) { n++; return api, nil }, time.Second)
	_ = b.Present(context.Background(), "_acme-challenge.foo.example.com", value)
	_ = b.CleanUp(context.Background(), "_acme-challenge.foo.example.com", value)
	if n != 2 {
		t.Fatalf("API created %d times, want once per operation (2)", n)
	}
}
