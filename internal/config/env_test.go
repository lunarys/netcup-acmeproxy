package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestFromEnvDefaults(t *testing.T) {
	s, err := FromEnv(env(map[string]string{
		"NETCUP_API_KEY": "key",
		"CLIENTS_FILE":   "/etc/clients.yaml",
	}))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if s.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", s.ListenAddr)
	}
	if s.LogFormat != "json" {
		t.Errorf("LogFormat = %q, want json", s.LogFormat)
	}
	if s.LogLevel.String() != "INFO" {
		t.Errorf("LogLevel = %v, want INFO", s.LogLevel)
	}
	if s.NetcupTimeout != 20*time.Second {
		t.Errorf("NetcupTimeout = %v, want 20s", s.NetcupTimeout)
	}
	if s.ClientsFile != "/etc/clients.yaml" {
		t.Errorf("ClientsFile = %q", s.ClientsFile)
	}
	if key, err := s.APIKey(); err != nil || key != "key" {
		t.Errorf("APIKey() = %q, %v; want key", key, err)
	}
}

func TestFromEnvOverrides(t *testing.T) {
	s, err := FromEnv(env(map[string]string{
		"LISTEN_ADDR":    "127.0.0.1:9000",
		"LOG_FORMAT":     "text",
		"LOG_LEVEL":      "debug",
		"NETCUP_TIMEOUT": "5s",
		"NETCUP_API_KEY": "key",
		"CLIENTS_FILE":   "c.yaml",
	}))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if s.ListenAddr != "127.0.0.1:9000" || s.LogFormat != "text" ||
		s.LogLevel.String() != "DEBUG" || s.NetcupTimeout != 5*time.Second {
		t.Fatalf("overrides not applied: %+v", s)
	}
}

func TestAPIKeyFileTakesPrecedenceAndIsReadEachTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-key")
	writeFile(t, path, "from-file\n")
	s, err := FromEnv(env(map[string]string{
		"NETCUP_API_KEY":      "from-env",
		"NETCUP_API_KEY_FILE": path,
		"CLIENTS_FILE":        "c.yaml",
	}))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if key, err := s.APIKey(); err != nil || key != "from-file" {
		t.Fatalf("APIKey() = %q, %v; want from-file (trailing newline trimmed)", key, err)
	}
	writeFile(t, path, "rotated")
	if key, _ := s.APIKey(); key != "rotated" {
		t.Fatalf("APIKey() after rotation = %q, want rotated", key)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIKey(); err == nil {
		t.Fatal("APIKey() with missing file succeeded, want error")
	}
	writeFile(t, path, "  \n")
	if _, err := s.APIKey(); err == nil {
		t.Fatal("APIKey() with empty file succeeded, want error")
	}
}

func TestFromEnvRejects(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"NETCUP_API_KEY": "key", "CLIENTS_FILE": "c.yaml"}
	}
	tests := map[string]func(map[string]string){
		"no api key":       func(m map[string]string) { delete(m, "NETCUP_API_KEY") },
		"no clients file":  func(m map[string]string) { delete(m, "CLIENTS_FILE") },
		"bad log format":   func(m map[string]string) { m["LOG_FORMAT"] = "xml" },
		"bad log level":    func(m map[string]string) { m["LOG_LEVEL"] = "loud" },
		"bad timeout":      func(m map[string]string) { m["NETCUP_TIMEOUT"] = "soon" },
		"zero timeout":     func(m map[string]string) { m["NETCUP_TIMEOUT"] = "0s" },
		"negative timeout": func(m map[string]string) { m["NETCUP_TIMEOUT"] = "-1s" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			m := base()
			mutate(m)
			if _, err := FromEnv(env(m)); err == nil {
				t.Fatal("FromEnv succeeded, want error")
			}
		})
	}
}

func TestClientsDomains(t *testing.T) {
	c, err := ParseClients([]byte(`
clients:
  a: {password: "` + pw32 + `", domains: ["*.foo.example.com", "BAR.example.com."]}
  b: {password: "` + pw32 + `", domains: ["foo.example.com"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := c.Domains()
	want := []string{"bar.example.com", "foo.example.com"} // normalised, deduplicated, sorted
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Domains() = %v, want %v", got, want)
	}
}
