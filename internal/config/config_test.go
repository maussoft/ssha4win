package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ssha4win")
	s, first := Load(dir)
	if !first || !reflect.DeepEqual(s, Default()) {
		t.Fatalf("first run: %+v, first %v", s, first)
	}
	if !s.LockWithWindows || !s.Pageant || !s.Autostart || s.Confirm || s.IdleMinutes != 0 {
		t.Fatalf("defaults: %+v", s)
	}
	s.Keys = []string{`C:\Users\me\.ssh\id_ed25519`}
	s.IdleMinutes, s.Confirm, s.Pageant = 15, true, false
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, first := Load(dir)
	if first || !reflect.DeepEqual(got, s) {
		t.Fatalf("loaded %+v, saved %+v, first %v", got, s, first)
	}
}

func TestLoadBadFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "settings.json")
	os.WriteFile(file, []byte("{not json"), 0o600)
	if s, first := Load(dir); first || !reflect.DeepEqual(s, Default()) {
		t.Fatalf("unreadable file: %+v, first %v", s, first)
	}
	os.WriteFile(file, []byte(`{"idleMinutes": -5, "lifetimeMinutes": 99999999}`), 0o600)
	if s, _ := Load(dir); s.IdleMinutes != 0 || s.LifetimeMinutes != MaxMinutes {
		t.Fatalf("times out of range: %+v", s)
	}
	// A setting that is not in an older file keeps its default.
	if s, _ := Load(dir); !s.LockWithWindows || !s.Pageant {
		t.Fatalf("missing settings: %+v", s)
	}
}

func TestDefaultKeys(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	os.MkdirAll(filepath.Join(ssh, "id_ecdsa"), 0o700) // a folder is not a key
	for _, name := range []string{"id_rsa", "id_ed25519", "id_ed25519.pub", "config"} {
		os.WriteFile(filepath.Join(ssh, name), nil, 0o600)
	}
	want := []string{filepath.Join(ssh, "id_ed25519"), filepath.Join(ssh, "id_rsa")}
	if got := DefaultKeys(home); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := DefaultKeys(filepath.Join(home, "nobody")); got != nil {
		t.Fatalf("without a .ssh folder: %v", got)
	}
}
