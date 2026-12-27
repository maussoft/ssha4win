package sshagent

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Policy says when keys lock by themselves and whether a signature needs
// the user's consent.
type Policy struct {
	// IdleLock locks a key that was not used for this long; 0 is never.
	IdleLock time.Duration
	// MaxLife locks a key this long after it was unlocked; 0 is never.
	MaxLife time.Duration
	// Confirm asks the user before every signature.
	Confirm bool
}

// KeyInfo describes a key in the list.
type KeyInfo struct {
	ID          int    // identifies the key until the program ends
	Name        string // short name for a menu
	Path        string // the key file; empty for a key that came from ssh-add
	Type        string // "ED25519", "RSA", ...; empty while the public key is not known
	Fingerprint string // SHA256:...; empty while the public key is not known
	Comment     string
	Encrypted   bool // unlocking needs a passphrase
	Unlocked    bool
}

// SignEvent reports a sign request that reached an unlocked key.
type SignEvent struct {
	Request
	Time time.Time
	Err  error // nil when the signature was made, ErrDenied when the user refused
}

var (
	// ErrDenied is the answer to a sign request that the user refused.
	ErrDenied = errors.New("the user denied the request")
	// ErrDuplicate is returned by AddFile for a key that is in the list.
	ErrDuplicate = errors.New("this key is already in the list")

	errNoKey = errors.New("no such key")
)

// Keyring is the list of keys with their lock state. All methods are safe
// to call from any goroutine.
type Keyring struct {
	// The callbacks are set before the keyring is used. They are called on
	// the goroutine that caused them, which is the one of a client
	// connection or the caller of a method, with no lock held.

	// OnChange is called when the list or the lock state of a key changed.
	OnChange func()
	// OnSign is called after a sign request was answered.
	OnSign func(SignEvent)
	// Confirm asks the user to allow a signature. Without it, requests
	// that need consent are denied.
	Confirm func(Request) bool
	// KnownHost returns the name of the server with this host key, or "".
	KnownHost func(ssh.PublicKey) string
	// Now is the clock; nil is the system clock.
	Now func() time.Time

	mu     sync.Mutex
	keys   []*entry
	nextID int
	policy Policy
}

type entry struct {
	id      int
	path    string // of a key file; empty for a key that a client added
	backend Backend

	unlockedAt time.Time
	usedAt     time.Time
	expires    time.Time // lifetime that the client asked for (ssh-add -t)
	confirm    bool      // consent that the client asked for (ssh-add -c)
}

// New returns an empty keyring.
func New() *Keyring { return &Keyring{nextID: 1} }

func (kr *Keyring) now() time.Time {
	if kr.Now != nil {
		return kr.Now()
	}
	// Without the monotonic clock, which stops while the computer sleeps:
	// a lifetime is meant in real time.
	return time.Now().Round(0)
}

func (kr *Keyring) changed() {
	if kr.OnChange != nil {
		kr.OnChange()
	}
}

// SetPolicy replaces the policy.
func (kr *Keyring) SetPolicy(p Policy) {
	kr.mu.Lock()
	kr.policy = p
	kr.mu.Unlock()
}

// Keys returns the keys in the order of the list.
func (kr *Keyring) Keys() []KeyInfo {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	infos := make([]KeyInfo, len(kr.keys))
	for i, e := range kr.keys {
		infos[i] = kr.info(e)
	}
	return infos
}

// Paths returns the key files in the list, which is what is saved.
func (kr *Keyring) Paths() []string {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	var paths []string
	for _, e := range kr.keys {
		if e.path != "" {
			paths = append(paths, e.path)
		}
	}
	return paths
}

// info describes an entry; kr.mu is held.
func (kr *Keyring) info(e *entry) KeyInfo {
	k := KeyInfo{
		ID:        e.id,
		Path:      e.path,
		Comment:   e.backend.Comment(),
		Encrypted: e.backend.Encrypted(),
		Unlocked:  e.backend.Unlocked(),
	}
	if pub := e.backend.PublicKey(); pub != nil {
		k.Type = keyType(pub)
		k.Fingerprint = ssh.FingerprintSHA256(pub)
	}
	switch {
	case e.path == "":
		k.Name = k.Comment
		if k.Name == "" {
			k.Name = "key from ssh-add"
		}
	default:
		k.Name = filepath.Base(e.path)
		for _, other := range kr.keys {
			// Two files with the same name: show their folders too.
			if other != e && other.path != "" && strings.EqualFold(filepath.Base(other.path), k.Name) {
				k.Name = filepath.Join(filepath.Base(filepath.Dir(e.path)), k.Name)
				break
			}
		}
	}
	return k
}

// keyType is the name of a key type as ssh-keygen prints it.
func keyType(pub ssh.PublicKey) string {
	t := pub.Type()
	cert := strings.Contains(t, "-cert-v01@openssh.com")
	t = strings.TrimSuffix(t, "-cert-v01@openssh.com")
	name := strings.ToUpper(t)
	switch {
	case strings.HasPrefix(t, "sk-ecdsa-"):
		name = "ECDSA-SK"
	case strings.HasPrefix(t, "sk-ssh-ed25519"):
		name = "ED25519-SK"
	case strings.HasPrefix(t, "ecdsa-"):
		name = "ECDSA"
	case t == ssh.KeyAlgoED25519:
		name = "ED25519"
	case t == ssh.KeyAlgoRSA:
		name = "RSA"
	case t == "ssh-dss":
		name = "DSA"
	}
	if cert {
		name += "-CERT"
	}
	return name
}

func (kr *Keyring) find(id int) *entry {
	for _, e := range kr.keys {
		if e.id == id {
			return e
		}
	}
	return nil
}

// findBlob finds the entry with this public key; kr.mu is held.
func (kr *Keyring) findBlob(blob []byte) *entry {
	for _, e := range kr.keys {
		if pub := e.backend.PublicKey(); pub != nil && bytes.Equal(pub.Marshal(), blob) {
			return e
		}
	}
	return nil
}

// AddFile puts a key file in the list, locked. For a file that is in the
// list already it returns that key and ErrDuplicate.
func (kr *Keyring) AddFile(path string) (KeyInfo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return KeyInfo{}, err
	}
	b, err := OpenFile(abs)
	if err != nil {
		return KeyInfo{}, err
	}
	kr.mu.Lock()
	for _, e := range kr.keys {
		same := e.path != "" && strings.EqualFold(e.path, abs)
		if pub := b.PublicKey(); !same && pub != nil && e.path != "" {
			other := e.backend.PublicKey()
			same = other != nil && bytes.Equal(other.Marshal(), pub.Marshal())
		}
		if same {
			info := kr.info(e)
			kr.mu.Unlock()
			return info, ErrDuplicate
		}
	}
	e := &entry{id: kr.nextID, path: abs, backend: b}
	kr.nextID++
	kr.keys = append(kr.keys, e)
	info := kr.info(e)
	kr.mu.Unlock()
	kr.changed()
	return info, nil
}

// Restore puts the key files of an earlier run in the list. A file that
// cannot be read stays in the list, since it may be on a drive that is not
// connected now; unlocking it tells what is wrong.
func (kr *Keyring) Restore(paths []string) {
	for _, path := range paths {
		_, err := kr.AddFile(path)
		if err == nil || errors.Is(err, ErrDuplicate) {
			continue
		}
		kr.mu.Lock()
		known := false
		for _, e := range kr.keys {
			known = known || strings.EqualFold(e.path, path)
		}
		if !known {
			kr.keys = append(kr.keys, &entry{id: kr.nextID, path: path, backend: &FileBackend{path: path}})
			kr.nextID++
		}
		kr.mu.Unlock()
	}
}

// AddBackend puts a key in the list that has the name of a key file and is
// not read from one, such as the keys of the demo.
func (kr *Keyring) AddBackend(path string, b Backend) KeyInfo {
	kr.mu.Lock()
	e := &entry{id: kr.nextID, path: path, backend: b}
	kr.nextID++
	kr.keys = append(kr.keys, e)
	info := kr.info(e)
	kr.mu.Unlock()
	kr.changed()
	return info
}

// Remove takes a key out of the list.
func (kr *Keyring) Remove(id int) {
	kr.mu.Lock()
	found := false
	for i, e := range kr.keys {
		if e.id == id {
			e.backend.Lock()
			kr.keys = append(kr.keys[:i], kr.keys[i+1:]...)
			found = true
			break
		}
	}
	kr.mu.Unlock()
	if found {
		kr.changed()
	}
}

// Unlock makes a key usable. The passphrase is ignored for a key that has
// none. A wrong passphrase gives ErrPassphrase.
func (kr *Keyring) Unlock(id int, passphrase []byte) error {
	kr.mu.Lock()
	e := kr.find(id)
	if e == nil {
		kr.mu.Unlock()
		return errNoKey
	}
	was := e.backend.Unlocked()
	err := e.backend.Unlock(passphrase)
	if err == nil && !was {
		e.unlockedAt, e.usedAt = kr.now(), time.Time{}
		e.expires, e.confirm = time.Time{}, false
	}
	kr.mu.Unlock()
	if err != nil {
		return err
	}
	// Also without a change of the lock state: the type and the fingerprint
	// of a key can become known here.
	kr.changed()
	return nil
}

// lock locks an entry and reports whether it has to leave the list, which
// is so for a key that cannot be unlocked again. kr.mu is held.
func (kr *Keyring) lock(e *entry) (remove bool) {
	e.backend.Lock()
	e.unlockedAt, e.usedAt, e.expires, e.confirm = time.Time{}, time.Time{}, time.Time{}, false
	return e.path == ""
}

// lockWhere locks the unlocked keys that match and reports whether there
// were any. kr.mu is held.
func (kr *Keyring) lockWhere(match func(*entry) bool) bool {
	changed := false
	kept := kr.keys[:0]
	for _, e := range kr.keys {
		if e.backend.Unlocked() && match(e) {
			changed = true
			if kr.lock(e) {
				continue
			}
		}
		kept = append(kept, e)
	}
	clear(kr.keys[len(kept):])
	kr.keys = kept
	return changed
}

// Lock locks one key.
func (kr *Keyring) Lock(id int) {
	kr.mu.Lock()
	changed := kr.lockWhere(func(e *entry) bool { return e.id == id })
	kr.mu.Unlock()
	if changed {
		kr.changed()
	}
}

// LockAll locks every key.
func (kr *Keyring) LockAll() {
	kr.mu.Lock()
	changed := kr.lockWhere(func(*entry) bool { return true })
	kr.mu.Unlock()
	if changed {
		kr.changed()
	}
}

// Expire locks the keys whose time is up. It is meant to be called every
// few seconds; a sign request checks the time as well.
func (kr *Keyring) Expire() {
	kr.mu.Lock()
	changed := kr.expire()
	kr.mu.Unlock()
	if changed {
		kr.changed()
	}
}

func (kr *Keyring) expire() bool {
	now, p := kr.now(), kr.policy
	return kr.lockWhere(func(e *entry) bool {
		last := e.unlockedAt
		if e.usedAt.After(last) {
			last = e.usedAt
		}
		switch {
		case p.IdleLock > 0 && now.Sub(last) >= p.IdleLock:
		case p.MaxLife > 0 && now.Sub(e.unlockedAt) >= p.MaxLife:
		case !e.expires.IsZero() && !now.Before(e.expires):
		default:
			return false
		}
		return true
	})
}

// Counts returns the number of keys and how many of them are unlocked.
func (kr *Keyring) Counts() (total, unlocked int) {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	for _, e := range kr.keys {
		if e.backend.Unlocked() {
			unlocked++
		}
	}
	return len(kr.keys), unlocked
}

func (k KeyInfo) String() string {
	if k.Type == "" {
		return k.Name
	}
	return fmt.Sprintf("%s (%s)", k.Name, k.Type)
}
