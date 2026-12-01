// Package sshagent is the agent itself: the keys, their lock state, the
// policy and the ssh-agent protocol. It has no user interface and runs on
// any platform. The tray icon is in internal/ui, and the named pipe and the
// Pageant window that clients connect to are in internal/endpoint.
package sshagent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Backend holds one private key and signs with it. The agent only asks for
// signatures and never for the key, so a backend can keep the key anywhere:
// FileBackend reads it from a key file, a later one can leave it on a smart
// card or a phone.
type Backend interface {
	// PublicKey is nil while the public key is not known, which is the case
	// for a locked key in an old PEM format that has no .pub file next to it.
	PublicKey() ssh.PublicKey
	// Comment is what "ssh-add -l" shows behind the key.
	Comment() string
	// Encrypted reports whether Unlock needs a passphrase.
	Encrypted() bool
	// Unlocked reports whether Sign works.
	Unlocked() bool
	// Unlock makes the key usable. It returns ErrPassphrase when the
	// passphrase is wrong or missing.
	Unlock(passphrase []byte) error
	// Lock forgets what Unlock loaded.
	Lock()
	// Sign signs data; flags choose the hash of an RSA signature.
	Sign(data []byte, flags agent.SignatureFlags) (*ssh.Signature, error)
}

var (
	// ErrPassphrase is returned by Unlock for a wrong or missing passphrase.
	ErrPassphrase = errors.New("wrong passphrase")
	// ErrLocked is returned by Sign for a key that is not unlocked.
	ErrLocked = errors.New("the key is locked")
)

// maxKeyFile is far above the size of any private key file.
const maxKeyFile = 1 << 20

// FileBackend is a private key in a file, in one of the formats that
// OpenSSH writes. The decrypted key is only in memory while it is unlocked.
type FileBackend struct {
	path      string
	pub       ssh.PublicKey
	comment   string
	encrypted bool

	key    any // the private key, nil while locked
	signer ssh.Signer
}

// OpenFile reads what can be known about a key file without its
// passphrase. The key stays locked.
func OpenFile(path string) (*FileBackend, error) {
	b := &FileBackend{path: path}
	key, err := b.read(nil)
	if err != nil && !errors.Is(err, ErrPassphrase) {
		return nil, err
	}
	wipe(key) // it is read again by Unlock
	b.readPub()
	return b, nil
}

// read parses the file and updates what it tells about the key. It returns
// ErrPassphrase when the key is encrypted and the passphrase does not fit.
func (b *FileBackend) read(passphrase []byte) (any, error) {
	data, err := readKeyFile(b.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the key file is not there: %s", b.path)
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	key, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil:
		b.encrypted = false
	case errors.As(err, &missing):
		b.encrypted = true
		if missing.PublicKey != nil {
			b.pub = missing.PublicKey
		}
		if len(passphrase) == 0 {
			return nil, ErrPassphrase
		}
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, ErrPassphrase
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read the key: %w", err)
		}
	default:
		return nil, notAKey(data, err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err == nil && signer.PublicKey().Type() == "ssh-dss" {
		err = errors.New("DSA keys are not supported")
	}
	if err != nil {
		wipe(key)
		return nil, fmt.Errorf("unsupported key: %w", err)
	}
	b.pub = signer.PublicKey()
	return key, nil
}

func readKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() || info.Size() > maxKeyFile {
		return nil, errors.New("this is not a private key file")
	}
	return os.ReadFile(path)
}

// notAKey explains why a file is not accepted, for the mistakes that are
// easy to make in a file dialog.
func notAKey(data []byte, err error) error {
	text := strings.TrimSpace(string(data))
	if strings.HasPrefix(text, "PuTTY-User-Key-File-") {
		return errors.New("this is a PuTTY key (.ppk), which is not supported. In PuTTYgen, load the key and choose Conversions, Export OpenSSH key")
	}
	if _, _, _, _, perr := ssh.ParseAuthorizedKey(data); perr == nil {
		return errors.New("this is a public key. Choose the private key, the file without .pub")
	}
	return fmt.Errorf("this is not a private key that OpenSSH writes (%w)", err)
}

// readPub takes the comment, and the public key when it is not known yet,
// from the .pub file that ssh-keygen writes next to a private key.
func (b *FileBackend) readPub() {
	data, err := readKeyFile(b.path + ".pub")
	if err != nil {
		return
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return
	}
	if b.pub == nil {
		b.pub = pub
	} else if !bytes.Equal(b.pub.Marshal(), pub.Marshal()) {
		return // the .pub file belongs to another key
	}
	b.comment = comment
}

// Path returns the name of the key file.
func (b *FileBackend) Path() string { return b.path }

func (b *FileBackend) PublicKey() ssh.PublicKey { return b.pub }

func (b *FileBackend) Comment() string {
	if b.comment != "" {
		return b.comment
	}
	return b.path
}

func (b *FileBackend) Encrypted() bool { return b.encrypted }

func (b *FileBackend) Unlocked() bool { return b.signer != nil }

func (b *FileBackend) Unlock(passphrase []byte) error {
	if b.Unlocked() {
		return nil
	}
	key, err := b.read(passphrase)
	if err != nil {
		return err
	}
	return b.adopt(key)
}

// adopt unlocks the backend with a private key that is already decrypted,
// which is what "ssh-add file" hands to the agent.
func (b *FileBackend) adopt(key any) error {
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return err
	}
	b.Lock()
	b.key, b.signer, b.pub = key, signer, signer.PublicKey()
	return nil
}

func (b *FileBackend) Lock() {
	wipe(b.key)
	b.key, b.signer = nil, nil
}

func (b *FileBackend) Sign(data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return sign(b.signer, data, flags)
}

// memoryBackend is a key that a client gave to the agent ("ssh-add file").
// There is nothing to unlock it from again, so locking it is the end of it.
type memoryBackend struct {
	key     any
	signer  ssh.Signer
	comment string
}

func newMemoryBackend(added agent.AddedKey) (*memoryBackend, error) {
	signer, err := ssh.NewSignerFromKey(added.PrivateKey)
	if err != nil {
		return nil, err
	}
	if cert := added.Certificate; cert != nil {
		if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
			return nil, errors.New("the certificate does not belong to the key")
		}
		if signer, err = ssh.NewCertSigner(cert, signer); err != nil {
			return nil, err
		}
	}
	return &memoryBackend{key: added.PrivateKey, signer: signer, comment: added.Comment}, nil
}

func (b *memoryBackend) PublicKey() ssh.PublicKey {
	if b.signer == nil {
		return nil
	}
	return b.signer.PublicKey()
}

func (b *memoryBackend) Comment() string { return b.comment }
func (b *memoryBackend) Encrypted() bool { return false }
func (b *memoryBackend) Unlocked() bool  { return b.signer != nil }

func (b *memoryBackend) Unlock([]byte) error {
	if b.Unlocked() {
		return nil
	}
	return ErrLocked
}

func (b *memoryBackend) Lock() {
	wipe(b.key)
	b.key, b.signer = nil, nil
}

func (b *memoryBackend) Sign(data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return sign(b.signer, data, flags)
}

// sign makes the signature. The flags ask for SHA-2 in an RSA signature
// and mean nothing for other keys.
func sign(signer ssh.Signer, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if signer == nil {
		return nil, ErrLocked
	}
	algorithm := ""
	switch signer.PublicKey().Type() {
	case ssh.KeyAlgoRSA:
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algorithm = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algorithm = ssh.KeyAlgoRSASHA256
		}
	case ssh.CertAlgoRSAv01:
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algorithm = ssh.CertAlgoRSASHA512v01
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algorithm = ssh.CertAlgoRSASHA256v01
		}
	}
	if algorithm == "" {
		return signer.Sign(rand.Reader, data)
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("the key cannot sign with %s", algorithm)
	}
	return as.SignWithAlgorithm(rand.Reader, data, algorithm)
}

// wipe overwrites a private key in memory, as far as Go allows: the parts
// of the key that are in reach are zeroed, copies that the crypto packages
// made for themselves are left to the garbage collector.
func wipe(key any) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		clear(*k)
	case *rsa.PrivateKey:
		wipeInt(k.D)
		for _, p := range k.Primes {
			wipeInt(p)
		}
		wipeInt(k.Precomputed.Dp)
		wipeInt(k.Precomputed.Dq)
		wipeInt(k.Precomputed.Qinv)
	case *ecdsa.PrivateKey:
		wipeInt(k.D) // deprecated for arithmetic, but the only way to reach it
	}
}

func wipeInt(n *big.Int) {
	if n == nil {
		return
	}
	words := n.Bits()
	clear(words[:cap(words)])
	n.SetInt64(0)
}
