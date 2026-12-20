package config

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func clientsYAML(name string) string {
	return "clients:\n  " + name + ": {password: \"" + pw32 + "\", domains: [\"foo.example.com\"]}\n"
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func knows(c *Clients, name string) bool {
	_, ok := c.Authenticate(name, pw32)
	return ok
}

func newTestWatcher(t *testing.T, content string) (*Watcher, string, *[]*Clients) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	writeFile(t, path, content)
	var loaded []*Clients
	w, err := NewWatcher(path, discard, func(c *Clients) { loaded = append(loaded, c) })
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	return w, path, &loaded
}

func TestWatcherLoadsInitialFile(t *testing.T) {
	w, _, loaded := newTestWatcher(t, clientsYAML("a"))
	if !knows(w.Current(), "a") {
		t.Fatal("initial client a not loaded")
	}
	if len(*loaded) != 1 || !knows((*loaded)[0], "a") {
		t.Fatalf("onLoad calls = %d, want 1 with client a", len(*loaded))
	}
}

func TestWatcherFailsOnInvalidOrMissingInitialFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewWatcher(filepath.Join(dir, "missing.yaml"), discard, func(*Clients) {}); err == nil {
		t.Error("missing file: NewWatcher succeeded, want error")
	}
	bad := filepath.Join(dir, "bad.yaml")
	writeFile(t, bad, "clients: {}")
	if _, err := NewWatcher(bad, discard, func(*Clients) {}); err == nil {
		t.Error("invalid file: NewWatcher succeeded, want error")
	}
}

func TestWatcherAppliesValidChange(t *testing.T) {
	w, path, loaded := newTestWatcher(t, clientsYAML("a"))
	writeFile(t, path, clientsYAML("b"))
	if err := w.Poll(); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !knows(w.Current(), "b") || knows(w.Current(), "a") {
		t.Fatal("change to client b not applied")
	}
	if len(*loaded) != 2 {
		t.Fatalf("onLoad calls = %d, want 2", len(*loaded))
	}
}

func TestWatcherIgnoresUnchangedFile(t *testing.T) {
	w, _, loaded := newTestWatcher(t, clientsYAML("a"))
	for range 3 {
		if err := w.Poll(); err != nil {
			t.Fatalf("Poll: %v", err)
		}
	}
	if len(*loaded) != 1 {
		t.Fatalf("onLoad calls = %d, want 1 (file never changed)", len(*loaded))
	}
}

func TestWatcherExitsWhenInvalidOnTwoPolls(t *testing.T) {
	w, path, _ := newTestWatcher(t, clientsYAML("a"))
	writeFile(t, path, "clients: [")
	if err := w.Poll(); err != nil {
		t.Fatalf("first poll with invalid file: %v, want nil (two-poll guard)", err)
	}
	if !knows(w.Current(), "a") {
		t.Fatal("old config not kept between the two polls")
	}
	if err := w.Poll(); err == nil {
		t.Fatal("second poll with invalid file: nil, want error")
	}
}

func TestWatcherRecoversWhenFixedBeforeSecondPoll(t *testing.T) {
	w, path, _ := newTestWatcher(t, clientsYAML("a"))
	writeFile(t, path, "clients: [") // half-written
	if err := w.Poll(); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, clientsYAML("b"))
	if err := w.Poll(); err != nil {
		t.Fatalf("poll after fix: %v", err)
	}
	if !knows(w.Current(), "b") {
		t.Fatal("fixed file not applied")
	}
	writeFile(t, path, "clients: [")
	if err := w.Poll(); err != nil {
		t.Fatalf("a new invalid version must get its own two-poll grace: %v", err)
	}
}

func TestWatcherExitsWhenFileGone(t *testing.T) {
	w, path, _ := newTestWatcher(t, clientsYAML("a"))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(); err != nil {
		t.Fatalf("first poll without file: %v, want nil", err)
	}
	if err := w.Poll(); err == nil {
		t.Fatal("second poll without file: nil, want error")
	}
}
