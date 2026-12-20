// Package backend defines what the proxy needs from a DNS provider.
package backend

import (
	"context"
	"errors"
)

// Backend writes and removes ACME challenge TXT records.
//
// fqdn is the normalised challenge record name (lowercase, no trailing dot,
// starting with _acme-challenge.). value is the TXT value.
type Backend interface {
	// Present adds value to the record. Adding a value that is already
	// present succeeds. Other values on the same record stay untouched.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes value from the record. Removing a value that is not
	// present succeeds. Other values on the same record stay untouched.
	CleanUp(ctx context.Context, fqdn, value string) error
}

// ErrUnavailable marks an error where the provider did not answer (timeout,
// connection failure), so that retrying later may succeed. Any other error
// means the provider answered with a failure that needs fixing.
var ErrUnavailable = errors.New("dns provider unavailable")
