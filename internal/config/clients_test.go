package config

import (
	"strings"
	"testing"
)

const pw32 = "0123456789abcdef0123456789abcdef" // exactly 32 characters

func TestParseClientsValid(t *testing.T) {
	clients, err := ParseClients([]byte(`
clients:
  foo-client:
    password: "` + pw32 + `"
    domains:
      - "*.foo.example.com"
  bar-client:
    password: "` + pw32 + `x"
    domains: ["bar.example.com"]
`))
	if err != nil {
		t.Fatalf("ParseClients: %v", err)
	}

	c, ok := clients.Authenticate("foo-client", pw32)
	if !ok {
		t.Fatal("foo-client with correct password rejected")
	}
	if c.Name != "foo-client" {
		t.Errorf("authenticated client name = %q, want foo-client", c.Name)
	}
	if !c.Policy.Allows("foo.example.com") || c.Policy.Allows("bar.example.com") {
		t.Error("foo-client got the wrong policy")
	}

	l, ok := clients.Authenticate("bar-client", pw32+"x")
	if !ok {
		t.Fatal("bar-client with correct password rejected")
	}
	if !l.Policy.Allows("bar.example.com") || l.Policy.Allows("foo.example.com") {
		t.Error("bar-client got the wrong policy")
	}
}

func TestAuthenticateRejects(t *testing.T) {
	clients, err := ParseClients([]byte(`
clients:
  a:
    password: "` + pw32 + `"
    domains: ["a.example.com"]
  b:
    password: "` + pw32 + `b"
    domains: ["b.example.com"]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, pass string }{
		{"a", pw32 + "b"}, // b's password for a
		{"b", pw32},       // a's password for b
		{"a", ""},
		{"a", pw32[:31]},
		{"A", pw32}, // names are case-sensitive
		{"unknown", pw32},
		{"", pw32},
	} {
		if _, ok := clients.Authenticate(tc.user, tc.pass); ok {
			t.Errorf("Authenticate(%q, %q) succeeded, want rejection", tc.user, tc.pass)
		}
	}
}

func TestParseClientsRejects(t *testing.T) {
	tests := map[string]string{
		"not yaml":   `clients: [`,
		"empty file": ``,
		"no clients": `clients: {}`,
		"unknown top-level key": `
listen: ":8080"
clients:
  a: {password: "` + pw32 + `", domains: ["a.example.com"]}`,
		"unknown client key (typo)": `
clients:
  a: {password: "` + pw32 + `", domain: ["a.example.com"]}`,
		"password too short": `
clients:
  a: {password: "` + pw32[:31] + `", domains: ["a.example.com"]}`,
		"password missing": `
clients:
  a: {domains: ["a.example.com"]}`,
		"domains missing": `
clients:
  a: {password: "` + pw32 + `"}`,
		"domains empty": `
clients:
  a: {password: "` + pw32 + `", domains: []}`,
		"invalid domain": `
clients:
  a: {password: "` + pw32 + `", domains: ["bad domain.com"]}`,
		"colon in client name": `
clients:
  "a:b": {password: "` + pw32 + `", domains: ["a.example.com"]}`,
		"empty client name": `
clients:
  "": {password: "` + pw32 + `", domains: ["a.example.com"]}`,
		"duplicate client": `
clients:
  a: {password: "` + pw32 + `", domains: ["a.example.com"]}
  a: {password: "` + pw32 + `", domains: ["b.example.com"]}`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseClients([]byte(strings.TrimPrefix(input, "\n"))); err == nil {
				t.Fatal("ParseClients succeeded, want error")
			}
		})
	}
}
