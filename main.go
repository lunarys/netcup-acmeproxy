// netcup-acmeproxy answers ACME DNS-01 challenges on behalf of clients that
// should not hold the netcup API key. It speaks the protocol of lego's
// httpreq DNS provider and writes the challenge records through netcup's REST
// API, allowing each client only the names configured for it.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	rest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"

	"github.com/lunarys/netcup-acmeproxy/internal/config"
	"github.com/lunarys/netcup-acmeproxy/internal/netcup"
	"github.com/lunarys/netcup-acmeproxy/internal/server"
)

// pollInterval is how often the clients file is checked for changes.
var pollInterval = 5 * time.Second

const shutdownTimeout = 10 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	newAPI := func(key string) netcup.API { return rest.NewClient(key, nil) }
	if err := run(ctx, os.Getenv, os.Stderr, newAPI, func(string) {}); err != nil {
		fmt.Fprintln(os.Stderr, "netcup-acmeproxy:", err)
		os.Exit(1)
	}
}

// run starts the proxy and blocks until ctx is done (then shuts down
// gracefully and returns nil) or a fatal error occurs. ready is called with
// the listen address once the server accepts connections.
func run(
	ctx context.Context,
	getenv func(string) string,
	logOut io.Writer,
	newAPI func(key string) netcup.API,
	ready func(addr string),
) error {
	settings, err := config.FromEnv(getenv)
	if err != nil {
		return err
	}
	logger := newLogger(settings, logOut)

	apiFactory := func() (netcup.API, error) {
		key, err := settings.APIKey()
		if err != nil {
			return nil, err
		}
		return newAPI(key), nil
	}

	checkZones := func(clients *config.Clients) {
		go func() {
			api, err := apiFactory()
			if err != nil {
				logger.Warn("cannot check zones", slog.String("error", err.Error()))
				return
			}
			checkCtx, cancel := context.WithTimeout(ctx, settings.NetcupTimeout)
			defer cancel()
			for _, p := range netcup.CheckZones(checkCtx, api, clients.Domains()) {
				logger.Warn("configured domain cannot be served",
					slog.String("domain", p.Domain), slog.String("problem", p.Problem))
			}
		}()
	}

	watcher, err := config.NewWatcher(settings.ClientsFile, logger, checkZones)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:           server.New(watcher.Current, netcup.New(apiFactory, settings.NetcupTimeout), logger),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      settings.NetcupTimeout + 10*time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", settings.ListenAddr)
	if err != nil {
		return err
	}
	logger.Info("listening", slog.String("addr", ln.Addr().String()))
	ready(ln.Addr().String())

	// A new variable, not a reassignment of ctx: the zone-check goroutines
	// started by NewWatcher read ctx concurrently.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	interval := pollInterval
	go func() {
		if err := watcher.Run(runCtx, interval); err != nil {
			errc <- err
		}
	}()

	var runErr error
	select {
	case <-runCtx.Done():
		logger.Info("shutting down")
	case runErr = <-errc:
		logger.Error("fatal", slog.String("error", runErr.Error()))
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()
	if err := srv.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

func newLogger(s *config.Settings, out io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: s.LogLevel}
	if s.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(out, opts))
	}
	return slog.New(slog.NewJSONHandler(out, opts))
}
