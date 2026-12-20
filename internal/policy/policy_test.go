package policy

import (
	"strings"
	"testing"
)

func TestChallengeName(t *testing.T) {
	tests := []struct {
		fqdn    string
		want    string
		wantErr bool
	}{
		{fqdn: "_acme-challenge.foo.example.com", want: "foo.example.com"},
		{fqdn: "_acme-challenge.foo.example.com.", want: "foo.example.com"},
		{fqdn: "_ACME-CHALLENGE.Sub.Foo.Example.COM", want: "sub.foo.example.com"},
		{fqdn: "_acme-challenge.com", want: "com"},

		{fqdn: "", wantErr: true},
		{fqdn: "foo.example.com", wantErr: true},
		{fqdn: "_acme-challenge.", wantErr: true},
		{fqdn: "_acme-challenge", wantErr: true},
		{fqdn: "_acme-challenge.foo.example.com..", wantErr: true},
		{fqdn: "_acme-challenge..example.com", wantErr: true},
		{fqdn: "_acme-challenge.*.foo.example.com", wantErr: true},
		{fqdn: "_acme-challenge._sub.foo.example.com", wantErr: true},
		{fqdn: "_acme-challenge.exa mple.com", wantErr: true},
		{fqdn: "_acme-challenge.-foo.example.com", wantErr: true},
		{fqdn: "_acme-challenge.foo-.example.com", wantErr: true},
		{fqdn: "_acme-challenge." + strings.Repeat("a", 64) + ".example.com", wantErr: true}, // label too long
		{fqdn: "x_acme-challenge.foo.example.com", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.fqdn, func(t *testing.T) {
			got, err := ChallengeName(tt.fqdn)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ChallengeName(%q) = %q, want error", tt.fqdn, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ChallengeName(%q) unexpected error: %v", tt.fqdn, err)
			}
			if got != tt.want {
				t.Fatalf("ChallengeName(%q) = %q, want %q", tt.fqdn, got, tt.want)
			}
		})
	}
}

func TestPolicyAllows(t *testing.T) {
	// "x" and "*.x" are the same entry: both allow exactly the challenge record
	// _acme-challenge.x. A record one label below would also unlock a wildcard
	// certificate for that label, i.e. names two levels below x.
	for _, entry := range []string{"*.foo.example.com", "foo.example.com", "FOO.Example.com.", "*.foo.example.com."} {
		p, err := New([]string{entry})
		if err != nil {
			t.Fatalf("New(%q): %v", entry, err)
		}
		tests := []struct {
			name string
			want bool
		}{
			{"foo.example.com", true},
			{"sub.foo.example.com", false},
			{"a.b.foo.example.com", false},
			{"example.com", false},
			{"xfoo.example.com", false},
			{"foo.xfoo.example.com", false},
			{"foo.example.com.evil.org", false},
			{"sub.foo.example.org", false},
		}
		for _, tt := range tests {
			if got := p.Allows(tt.name); got != tt.want {
				t.Errorf("entry %q: Allows(%q) = %v, want %v", entry, tt.name, got, tt.want)
			}
		}
	}
}

func TestPolicyAllowsAnyOfSeveralDomains(t *testing.T) {
	p, err := New([]string{"*.foo.example.com", "bar.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"foo.example.com":     true,
		"bar.example.com":     true,
		"sub.foo.example.com": false,
		"baz.example.com":     false,
	} {
		if got := p.Allows(name); got != want {
			t.Errorf("Allows(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNewRejectsInvalidDomains(t *testing.T) {
	for _, domains := range [][]string{
		nil,
		{},
		{""},
		{"*"},
		{"*."},
		{"com"},
		{"*.com"},
		{"foo.*.example.com"},
		{"**.example.com"},
		{"*foo.example.com"},
		{"exa mple.com"},
		{"-a.example.com"},
		{"_x.example.com"},
		{"example..com"},
		{"example.com.."},
		{"foo.example.com", "bad domain.com"},
	} {
		if _, err := New(domains); err == nil {
			t.Errorf("New(%q) succeeded, want error", domains)
		}
	}
}
