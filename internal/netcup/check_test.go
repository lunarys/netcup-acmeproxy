package netcup

import (
	"context"
	"errors"
	"net/url"
	"testing"
)

func TestCheckZones(t *testing.T) {
	api := newFakeAPI()
	problems := CheckZones(context.Background(), api, []string{
		"foo.example.com", // fine: zone example.com on CloudDNS
		"example.com",     // fine: the zone itself
		"foo.other.net",   // no zone in the account
		"foo.legacy.org",  // zone not on CloudDNS
	})
	if len(problems) != 2 {
		t.Fatalf("problems = %v, want exactly 2", problems)
	}
	if problems[0].Domain != "foo.other.net" || problems[1].Domain != "foo.legacy.org" {
		t.Fatalf("problems for wrong domains: %v", problems)
	}
}

func TestCheckZonesReportsUncheckable(t *testing.T) {
	api := newFakeAPI()
	api.resolveErr = &url.Error{Op: "Get", URL: "https://api.netcup.com/v1", Err: errors.New("connection refused")}
	problems := CheckZones(context.Background(), api, []string{"foo.example.com"})
	if len(problems) != 1 || problems[0].Domain != "foo.example.com" {
		t.Fatalf("problems = %v, want one for foo.example.com", problems)
	}
}
