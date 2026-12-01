// Package config keeps the settings of ssha4win in
// %APPDATA%\ssha4win\settings.json. Only the names of the key files are
// kept; a key or a passphrase is never written.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Settings is everything that is remembered between runs.
type Settings struct {
	// Keys are the key files in the list, in the order of the menu.
	Keys []string `json:"keys"`

	// IdleMinutes locks a key that was not used for this long and
	// LifetimeMinutes locks a key this long after it was unlocked; 0 is
	// never.
	IdleMinutes     int `json:"idleMinutes"`
	LifetimeMinutes int `json:"lifetimeMinutes"`
	// LockWithWindows locks the keys when Windows is locked, goes to sleep
	// or the user signs out.
	LockWithWindows bool `json:"lockWithWindows"`
	// Confirm asks before every use of a key.
	Confirm bool `json:"confirm"`
	// Pageant answers PuTTY and WinSCP as Pageant does.
	Pageant bool `json:"pageant"`
	// Autostart starts ssha4win when the user signs in.
	Autostart bool `json:"autostart"`
}

// MaxMinutes is the longest time that can be set: a week.
const MaxMinutes = 7 * 24 * 60

// Default returns the settings of a first run.
func Default() *Settings {
	return &Settings{LockWithWindows: true, Pageant: true, Autostart: true}
}

// Dir returns the folder of the settings file.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "ssha4win"), nil
}

// Load reads the settings; without a readable file it returns the defaults.
// First reports that there is no settings file yet.
func Load(dir string) (s *Settings, first bool) {
	s = Default()
	data, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		return s, os.IsNotExist(err)
	}
	if json.Unmarshal(data, s) != nil {
		return Default(), false
	}
	s.IdleMinutes = clamp(s.IdleMinutes)
	s.LifetimeMinutes = clamp(s.LifetimeMinutes)
	return s, false
}

func clamp(minutes int) int {
	return max(0, min(minutes, MaxMinutes))
}

// Save writes the settings.
func (s *Settings) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "settings.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "settings.json"))
}

// DefaultKeys returns the key files that ssh uses by itself, as far as they
// exist in the .ssh folder of the user. They fill the list on a first run.
func DefaultKeys(home string) []string {
	var keys []string
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		path := filepath.Join(home, ".ssh", name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			keys = append(keys, path)
		}
	}
	return keys
}
