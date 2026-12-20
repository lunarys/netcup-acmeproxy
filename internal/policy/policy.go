// Package policy decides which ACME DNS-01 challenge records a client may
// write.
//
// A client is configured with certificate names, and may write exactly the
// challenge records of those names. "x" and "*.x" are the same entry: the CA
// validates both through the record _acme-challenge.x, so the proxy, which
// only sees record names, cannot tell them apart.
//
// Nothing below x is allowed implicitly. The record _acme-challenge.foo.x
// would validate not only foo.x but also *.foo.x, reaching names two levels
// below x. Names one level below are covered by the *.x certificate anyway;
// an explicit foo.x has to be listed.
package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ChallengePrefix is the label every DNS-01 challenge record starts with.
const ChallengePrefix = "_acme-challenge."

// Policy is the set of names one client may answer challenges for.
type Policy struct {
	domains []string
}

// ChallengeName validates a challenge record name and returns the name it
// answers for, without the _acme-challenge prefix. The name is lowercased and
// one trailing dot is removed.
func ChallengeName(fqdn string) (string, error) {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	name, found := strings.CutPrefix(fqdn, ChallengePrefix)
	if !found {
		return "", fmt.Errorf("%q does not start with %q", fqdn, ChallengePrefix)
	}
	if err := validateName(name); err != nil {
		return "", err
	}
	return name, nil
}

// New builds a policy from certificate names such as "*.foo.example.com" or
// "foo.example.com". At least one name is required, and each must have at
// least two labels.
func New(domains []string) (*Policy, error) {
	if len(domains) == 0 {
		return nil, errors.New("no domains given")
	}
	p := &Policy{}
	for _, d := range domains {
		normalized, err := normalizeDomain(d)
		if err != nil {
			return nil, err
		}
		p.domains = append(p.domains, normalized)
	}
	return p, nil
}

// Allows reports whether the challenge for name (as returned by
// ChallengeName) may be answered under this policy.
func (p *Policy) Allows(name string) bool {
	return slices.Contains(p.domains, name)
}

// Domains returns the policy's domains, normalised (lowercase, no wildcard
// prefix, no trailing dot).
func (p *Policy) Domains() []string {
	return append([]string(nil), p.domains...)
}

func normalizeDomain(d string) (string, error) {
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	d = strings.TrimPrefix(d, "*.")
	if err := validateName(d); err != nil {
		return "", err
	}
	if !strings.Contains(d, ".") {
		return "", fmt.Errorf("domain %q needs at least two labels", d)
	}
	return d, nil
}

// validateName checks a lowercased host name without trailing dot: labels of
// 1-63 letters, digits and hyphens, not starting or ending with a hyphen.
func validateName(name string) error {
	if name == "" {
		return errors.New("empty name")
	}
	if len(name) > 253 {
		return fmt.Errorf("name %q is too long", name)
	}
	for label := range strings.SplitSeq(name, ".") {
		if err := validateLabel(label); err != nil {
			return fmt.Errorf("invalid name %q: %w", name, err)
		}
	}
	return nil
}

func validateLabel(label string) error {
	if label == "" {
		return errors.New("empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("label %q longer than 63 characters", label)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with a hyphen", label)
	}
	for _, c := range label {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("label %q contains %q", label, c)
		}
	}
	return nil
}
