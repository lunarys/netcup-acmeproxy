package main

// End-to-end test against the real netcup API. It is skipped unless
// NETCUP_E2E_API_KEY and NETCUP_E2E_DOMAIN (a zone on netcup CloudDNS) are
// set, and is meant to be run by hand:
//
//	NETCUP_E2E_API_KEY=... NETCUP_E2E_DOMAIN=example.com go test -run E2E -v .
//
// It drives the proxy only through its HTTP API and checks what the proxy
// promises its clients: several values can be presented on one name, and a
// cleanup removes only its own value. The netcup listing is used to observe
// the result.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"github.com/lunarys/netcup-acmeproxy/internal/netcup"
)

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// challengeValue returns a value shaped like a real DNS-01 TXT value.
func challengeValue(t *testing.T) string {
	sum := sha256.Sum256([]byte(randomHex(t, 16)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestE2ETwoValuesOnOneName(t *testing.T) {
	key, domain := os.Getenv("NETCUP_E2E_API_KEY"), os.Getenv("NETCUP_E2E_DOMAIN")
	if key == "" || domain == "" {
		t.Skip("set NETCUP_E2E_API_KEY and NETCUP_E2E_DOMAIN to run the end-to-end test")
	}

	label := "e2e-" + randomHex(t, 4)
	name := label + "." + domain
	fqdn := "_acme-challenge." + name
	v1, v2 := challengeValue(t), challengeValue(t)

	api := rest.NewClient(key, nil)
	ctx := context.Background()
	zone, err := api.ResolveDomain(ctx, name)
	if err != nil {
		t.Fatalf("resolve %s: %v", name, err)
	}
	t.Cleanup(func() {
		for _, v := range []string{v1, v2} {
			if err := api.DeleteAcmeChallenge(context.Background(), zone.Id, label, v); err != nil && !rest.IsNotFound(err) {
				t.Errorf("cleanup of %s=%s failed, record may remain: %v", label, v, err)
			}
		}
	})

	vars := map[string]string{
		"LISTEN_ADDR":    "127.0.0.1:0",
		"NETCUP_API_KEY": key,
		"CLIENTS_FILE":   writeClients(t, "clients:\n  e2e: {password: \""+testPassword+"\", domains: [\""+name+"\"]}\n"),
	}
	s := startRun(t, vars, func(k string) netcup.API { return rest.NewClient(k, nil) })

	post := func(path, value string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "http://"+s.addr+path,
			strings.NewReader(fmt.Sprintf(`{"fqdn":%q,"value":%q}`, fqdn+".", value)))
		req.SetBasicAuth("e2e", testPassword)
		resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	values := func() []string {
		t.Helper()
		challenges, err := api.GetAcmeChallenges(ctx, zone.Id)
		if err != nil {
			t.Fatalf("list challenges: %v", err)
		}
		var vs []string
		for _, c := range challenges {
			if c.Scope == label {
				vs = append(vs, c.Value)
			}
		}
		slices.Sort(vs)
		return vs
	}
	sorted := func(vs ...string) []string { slices.Sort(vs); return vs }

	for _, v := range []string{v1, v2, v1} { // v1 twice: present is idempotent
		if code := post("/present", v); code != http.StatusOK {
			t.Fatalf("present = %d, want 200", code)
		}
	}
	if got, want := values(), sorted(v1, v2); !slices.Equal(got, want) {
		t.Fatalf("after two presents: values = %v, want %v", got, want)
	}

	if code := post("/cleanup", v1); code != http.StatusOK {
		t.Fatalf("cleanup = %d, want 200", code)
	}
	if got, want := values(), []string{v2}; !slices.Equal(got, want) {
		t.Fatalf("after cleanup of one value: values = %v, want %v", got, want)
	}

	for range 2 { // second cleanup of the same value: idempotent
		if code := post("/cleanup", v2); code != http.StatusOK {
			t.Fatalf("cleanup = %d, want 200", code)
		}
	}
	if got := values(); len(got) != 0 {
		t.Fatalf("after cleanup of both values: values = %v, want none", got)
	}
}
