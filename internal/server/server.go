// Package server implements the HTTP API spoken by lego's httpreq DNS
// provider: POST /present and POST /cleanup with a JSON body
// {"fqdn": ..., "value": ...} and HTTP basic auth.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lunarys/netcup-acmeproxy/internal/backend"
	"github.com/lunarys/netcup-acmeproxy/internal/config"
	"github.com/lunarys/netcup-acmeproxy/internal/policy"
)

// MaxBodyBytes is the largest request body accepted.
const MaxBodyBytes = 4096

// valueLength is the length of a DNS-01 TXT value: the base64url encoding,
// without padding, of a SHA-256 digest.
const valueLength = 43

type handler struct {
	clients func() *config.Clients
	backend backend.Backend
	logger  *slog.Logger
}

// New returns the proxy's HTTP handler. clients is called on every request,
// so a reloaded client set takes effect immediately.
func New(clients func() *config.Clients, b backend.Backend, logger *slog.Logger) http.Handler {
	h := &handler{clients: clients, backend: b, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /present", h.challenge("present", b.Present))
	mux.HandleFunc("POST /cleanup", h.challenge("cleanup", b.CleanUp))
	mux.HandleFunc("GET /healthz", h.healthz)
	return mux
}

func (h *handler) healthz(w http.ResponseWriter, _ *http.Request) {
	if h.clients() == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type requestBody struct {
	FQDN  string `json:"fqdn"`
	Value string `json:"value"`
}

// operation is Backend.Present or Backend.CleanUp.
type operation func(ctx context.Context, fqdn, value string) error

func (h *handler) challenge(action string, op operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		user, pass, _ := r.BasicAuth()
		attrs := []any{slog.String("action", action), slog.String("client", user)}
		status, fqdn, detail := h.handle(r, user, pass, op)
		if fqdn != "" {
			attrs = append(attrs, slog.String("fqdn", fqdn))
		}
		attrs = append(attrs, slog.Int("status", status), slog.Duration("duration", time.Since(start)))
		if detail != "" {
			attrs = append(attrs, slog.String("reason", detail))
		}
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		h.logger.Log(r.Context(), level, "request", attrs...)

		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="netcup-acmeproxy"`)
		}
		w.WriteHeader(status)
	}
}

// handle runs the checks in the documented order and returns the status, the
// normalised record name (if known) and a reason for the log.
func (h *handler) handle(r *http.Request, user, pass string, op operation) (int, string, string) {
	client, ok := h.clients().Authenticate(user, pass)
	if !ok {
		return http.StatusUnauthorized, "", "authentication failed"
	}

	var req requestBody
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBodyBytes)).Decode(&req); err != nil {
		return http.StatusBadRequest, "", "invalid body: " + err.Error()
	}
	if !validValue(req.Value) {
		return http.StatusBadRequest, "", "invalid value"
	}
	name, err := policy.ChallengeName(req.FQDN)
	if err != nil {
		return http.StatusBadRequest, "", "invalid fqdn: " + err.Error()
	}
	fqdn := policy.ChallengePrefix + name

	if !client.Policy.Allows(name) {
		return http.StatusForbidden, fqdn, "fqdn not allowed for this client"
	}

	h.logger.Debug("calling backend",
		slog.String("client", client.Name), slog.String("fqdn", fqdn), slog.String("value", req.Value))
	if err := op(r.Context(), fqdn, req.Value); err != nil {
		if errors.Is(err, backend.ErrUnavailable) {
			return http.StatusGatewayTimeout, fqdn, err.Error()
		}
		return http.StatusBadGateway, fqdn, err.Error()
	}
	return http.StatusOK, fqdn, ""
}

func validValue(v string) bool {
	if len(v) != valueLength {
		return false
	}
	for _, c := range v {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
