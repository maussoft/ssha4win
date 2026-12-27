//go:build windows

package ui

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"

	"github.com/maussoft/ssha4win/internal/sshagent"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// With --demo ssha4win starts with keys that are made up, to make
// screenshots without those of the user: it asks the question before a key is
// used, and the menu and the settings work as usual. No key file or setting
// is read and nothing is saved. Other programs cannot reach the keys: there
// is no pipe and no Pageant window, so the real agent can run next to it.

// demoKey is a key without a file. Any passphrase unlocks it.
type demoKey struct {
	signer   ssh.Signer
	comment  string
	unlocked bool
}

func (k *demoKey) PublicKey() ssh.PublicKey { return k.signer.PublicKey() }
func (k *demoKey) Comment() string          { return k.comment }
func (k *demoKey) Encrypted() bool          { return true }
func (k *demoKey) Unlocked() bool           { return k.unlocked }
func (k *demoKey) Lock()                    { k.unlocked = false }

func (k *demoKey) Unlock(passphrase []byte) error {
	if len(passphrase) == 0 {
		return sshagent.ErrPassphrase
	}
	k.unlocked = true
	return nil
}

// Sign never happens: nothing can ask for it.
func (k *demoKey) Sign([]byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, sshagent.ErrLocked
}

func (a *App) demoKeys() {
	add := func(name, comment string, key any, unlocked bool) {
		if signer, err := ssh.NewSignerFromKey(key); err == nil {
			a.kr.AddBackend(`C:\Users\sam\.ssh\`+name, &demoKey{signer: signer, comment: comment, unlocked: unlocked})
		}
	}
	_, own, _ := ed25519.GenerateKey(rand.Reader)
	add("id_ed25519", "sam@example.com", own, true)
	_, git, _ := ed25519.GenerateKey(rand.Reader)
	add("git-signing", "sam@example.com", git, true)
	if work, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
		add("id_ecdsa_work", "sam@work.example.com", work, false)
	}
}

// demoRequest asks to use the first key, as an ssh that logs in would.
func (a *App) demoRequest() {
	keys := a.kr.Keys()
	if len(keys) == 0 {
		return
	}
	a.confirm(sshagent.Request{
		Key: keys[0], Client: `C:\Windows\System32\OpenSSH\ssh.exe`,
		Purpose: sshagent.PurposeLogin, User: "sam", Host: "server.example.com",
	})
}
