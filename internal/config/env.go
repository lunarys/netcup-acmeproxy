package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
)

// Settings are the general settings, read from environment variables.
type Settings struct {
	ListenAddr    string        // LISTEN_ADDR, default ":8080"
	LogFormat     string        // LOG_FORMAT: "json" (default) or "text"
	LogLevel      slog.Level    // LOG_LEVEL: debug, info (default), warn, error
	NetcupTimeout time.Duration // NETCUP_TIMEOUT, default 20s
	ClientsFile   string        // CLIENTS_FILE, required

	// APIKey returns the netcup API key: the content of NETCUP_API_KEY_FILE,
	// read on every call so a rotated key needs no restart, or else
	// NETCUP_API_KEY.
	APIKey func() (string, error)
}

// FromEnv reads the settings. getenv is usually os.Getenv.
func FromEnv(getenv func(string) string) (*Settings, error) {
	s := &Settings{
		ListenAddr:    getenvDefault(getenv, "LISTEN_ADDR", ":8080"),
		LogFormat:     getenvDefault(getenv, "LOG_FORMAT", "json"),
		NetcupTimeout: 20 * time.Second,
		ClientsFile:   getenv("CLIENTS_FILE"),
	}
	var errs []error

	if s.LogFormat != "json" && s.LogFormat != "text" {
		errs = append(errs, fmt.Errorf("LOG_FORMAT must be json or text, got %q", s.LogFormat))
	}
	if v := getenv("LOG_LEVEL"); v != "" {
		if err := s.LogLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Errorf("LOG_LEVEL: %w", err))
		}
	}
	if v := getenv("NETCUP_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("NETCUP_TIMEOUT: %w", err))
		case d <= 0:
			errs = append(errs, fmt.Errorf("NETCUP_TIMEOUT must be positive, got %s", v))
		default:
			s.NetcupTimeout = d
		}
	}
	if s.ClientsFile == "" {
		errs = append(errs, errors.New("CLIENTS_FILE is required"))
	}

	keyFile, key := getenv("NETCUP_API_KEY_FILE"), getenv("NETCUP_API_KEY")
	switch {
	case keyFile != "":
		s.APIKey = func() (string, error) {
			b, err := os.ReadFile(keyFile)
			if err != nil {
				return "", fmt.Errorf("NETCUP_API_KEY_FILE: %w", err)
			}
			k := strings.TrimSpace(string(b))
			if k == "" {
				return "", fmt.Errorf("NETCUP_API_KEY_FILE %s is empty", keyFile)
			}
			return k, nil
		}
	case key != "":
		s.APIKey = func() (string, error) { return key, nil }
	default:
		errs = append(errs, errors.New("NETCUP_API_KEY_FILE or NETCUP_API_KEY is required"))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

func getenvDefault(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}
