// Package netcup implements the proxy's backend on netcup's REST API
// (https://api.netcup.com/v1). Only zones on netcup's CloudDNS backend can be
// managed through it.
package netcup

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"github.com/lunarys/netcup-acmeproxy/internal/backend"
)

// API is the part of the netcup REST client the backend uses.
type API interface {
	ResolveDomain(ctx context.Context, name string) (*rest.Domain, error)
	AddAcmeChallenge(ctx context.Context, domainID int, scope, value string) ([]rest.AcmeChallenge, error)
	DeleteAcmeChallenge(ctx context.Context, domainID int, scope, value string) error
}

var _ API = (*rest.Client)(nil)

// Backend writes challenge records through the netcup REST API.
type Backend struct {
	newAPI  func() (API, error)
	timeout time.Duration
}

var _ backend.Backend = (*Backend)(nil)

// New returns a backend. newAPI is called once per operation, so a rotated
// API key takes effect without a restart. timeout bounds each operation.
func New(newAPI func() (API, error), timeout time.Duration) *Backend {
	return &Backend{newAPI: newAPI, timeout: timeout}
}

// Present adds value to the challenge record fqdn.
func (b *Backend) Present(ctx context.Context, fqdn, value string) error {
	return b.run(ctx, fqdn, func(ctx context.Context, api API, d *rest.Domain, scope string) error {
		_, err := api.AddAcmeChallenge(ctx, d.Id, scope, value)
		return err
	})
}

// CleanUp removes value from the challenge record fqdn. A value that is not
// present counts as removed.
func (b *Backend) CleanUp(ctx context.Context, fqdn, value string) error {
	return b.run(ctx, fqdn, func(ctx context.Context, api API, d *rest.Domain, scope string) error {
		err := api.DeleteAcmeChallenge(ctx, d.Id, scope, value)
		if rest.IsNotFound(err) {
			return nil
		}
		return err
	})
}

// zoneOp runs against the zone that owns a challenge record; scope is the
// record name relative to the zone, as the REST API expects it.
type zoneOp func(ctx context.Context, api API, zone *rest.Domain, scope string) error

func (b *Backend) run(ctx context.Context, fqdn string, op zoneOp) error {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	api, err := b.newAPI()
	if err != nil {
		return fmt.Errorf("netcup client: %w", err)
	}
	d, err := api.ResolveDomain(ctx, fqdn)
	if err != nil {
		return classify(fmt.Errorf("find zone for %q: %w", fqdn, err))
	}
	if !d.IsDnsManaged {
		return fmt.Errorf("zone %q is not on netcup CloudDNS and cannot be managed through the REST API", d.Fqdn)
	}
	scope, err := rest.AcmeScope(fqdn, d.Fqdn)
	if err != nil {
		return err
	}
	return classify(op(ctx, api, d, scope))
}

// classify marks errors where netcup did not answer as backend.ErrUnavailable.
// An *APIError means netcup answered; anything at the transport level or a
// timeout means it did not.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*rest.APIError](err); ok {
		return err
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", backend.ErrUnavailable, err)
	}
	return err
}
