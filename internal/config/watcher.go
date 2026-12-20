package config

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

// Watcher holds the current client set and reloads it when the clients file
// changes.
//
// A valid new version is applied right away. An invalid one (or a missing
// file) is tolerated for one poll, in case it was caught half-written; if it
// is still invalid on the next poll, Poll returns an error and the process is
// expected to exit, the same as when the file is invalid at startup. The
// running configuration therefore never silently diverges from the file.
type Watcher struct {
	path    string
	logger  *slog.Logger
	onLoad  func(*Clients)
	current atomic.Pointer[Clients]
	content []byte // content of the applied version
	pending bool   // previous poll saw an invalid version
}

// NewWatcher loads the clients file. onLoad is called with every version that
// is applied, including the initial one.
func NewWatcher(path string, logger *slog.Logger, onLoad func(*Clients)) (*Watcher, error) {
	w := &Watcher{path: path, logger: logger, onLoad: onLoad}
	content, clients, err := w.load()
	if err != nil {
		return nil, err
	}
	w.apply(content, clients)
	return w, nil
}

// Current returns the client set in effect.
func (w *Watcher) Current() *Clients {
	return w.current.Load()
}

// Poll checks the file once. It returns an error only when the file has been
// invalid on two consecutive polls.
func (w *Watcher) Poll() error {
	content, clients, err := w.load()
	if err == nil {
		if !bytes.Equal(content, w.content) {
			w.apply(content, clients)
			w.logger.Info("clients file reloaded", slog.String("path", w.path))
		}
		w.pending = false
		return nil
	}
	if w.pending {
		return fmt.Errorf("clients file still invalid: %w", err)
	}
	w.pending = true
	w.logger.Error("clients file invalid, exiting if still invalid on the next poll",
		slog.String("path", w.path), slog.String("error", err.Error()))
	return nil
}

// Run polls every interval until ctx is done or the file stays invalid.
func (w *Watcher) Run(ctx context.Context, interval time.Duration) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := w.Poll(); err != nil {
				return err
			}
		}
	}
}

func (w *Watcher) load() ([]byte, *Clients, error) {
	content, err := os.ReadFile(w.path)
	if err != nil {
		return nil, nil, err
	}
	clients, err := ParseClients(content)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", w.path, err)
	}
	return content, clients, nil
}

func (w *Watcher) apply(content []byte, clients *Clients) {
	w.content = content
	w.current.Store(clients)
	w.onLoad(clients)
}
