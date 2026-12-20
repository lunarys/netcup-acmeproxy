// Package config loads the proxy's configuration: general settings from the
// environment and the clients from a YAML file.
package config

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/lunarys/netcup-acmeproxy/internal/policy"
)

// MinPasswordLength is the shortest client password accepted. Passwords are
// compared in plain text, so they have to be long random strings for guessing
// to be pointless.
const MinPasswordLength = 32

// Client is an authenticated client and the names it may answer challenges for.
type Client struct {
	Name   string
	Policy *policy.Policy
}

type client struct {
	Client
	password []byte
}

// Clients is a validated set of clients.
type Clients struct {
	byName map[string]*client
}

type fileFormat struct {
	Clients map[string]*clientFormat `yaml:"clients"`
}

type clientFormat struct {
	Password string   `yaml:"password"`
	Domains  []string `yaml:"domains"`
}

// ParseClients parses and validates a clients file. Unknown keys are errors,
// so a typo cannot silently leave a client without permissions.
func ParseClients(data []byte) (*Clients, error) {
	var f fileFormat
	if err := yaml.Load(data, &f, yaml.WithKnownFields()); err != nil {
		return nil, fmt.Errorf("parse clients file: %w", err)
	}
	if len(f.Clients) == 0 {
		return nil, errors.New("clients file defines no clients")
	}

	clients := &Clients{byName: map[string]*client{}}
	for name, cf := range f.Clients {
		if name == "" || strings.Contains(name, ":") {
			return nil, fmt.Errorf("client name %q: must be non-empty and must not contain ':'", name)
		}
		if cf == nil {
			return nil, fmt.Errorf("client %q: no settings", name)
		}
		if len(cf.Password) < MinPasswordLength {
			return nil, fmt.Errorf("client %q: password must be at least %d characters", name, MinPasswordLength)
		}
		p, err := policy.New(cf.Domains)
		if err != nil {
			return nil, fmt.Errorf("client %q: domains: %w", name, err)
		}
		clients.byName[name] = &client{
			Client:   Client{Name: name, Policy: p},
			password: []byte(cf.Password),
		}
	}
	return clients, nil
}

// Authenticate returns the client for the given basic-auth credentials.
func (c *Clients) Authenticate(user, pass string) (*Client, bool) {
	cl, found := c.byName[user]
	if !found {
		return nil, false
	}
	if subtle.ConstantTimeCompare(cl.password, []byte(pass)) != 1 {
		return nil, false
	}
	return &cl.Client, true
}

// Domains returns every domain any client may answer challenges for,
// normalised, deduplicated and sorted.
func (c *Clients) Domains() []string {
	seen := map[string]bool{}
	for _, cl := range c.byName {
		for _, d := range cl.Policy.Domains() {
			seen[d] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}
