package sshagent

import (
	"bytes"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sessionBind is the extension with which ssh (OpenSSH 8.9 and later) tells
// the agent which server a connection is for.
const sessionBind = "session-bind@openssh.com"

// Session answers the requests of one client connection. It implements
// agent.ExtendedAgent, so agent.ServeAgent speaks the protocol for it.
type Session struct {
	kr     *Keyring
	client string
	binds  []binding
}

// binding is one session-bind: the server that an SSH session, known by its
// identifier, was set up with.
type binding struct {
	sessionID  []byte
	hostKey    ssh.PublicKey
	forwarding bool // the session forwards this agent connection to that server
}

// NewSession returns the handler for a new client connection. Client names
// the program at the other end, when the endpoint knows it.
func (kr *Keyring) NewSession(client string) *Session {
	return &Session{kr: kr, client: client}
}

// Serve answers the requests of a client until it disconnects.
func (kr *Keyring) Serve(conn io.ReadWriter, client string) error {
	err := agent.ServeAgent(kr.NewSession(client), conn)
	if err == io.EOF {
		return nil
	}
	return err
}

// Handle answers a single request message, with its length in front, and
// returns the reply in the same form. It is for clients that send one
// request at a time, as PuTTY does to Pageant.
func (kr *Keyring) Handle(request []byte, client string) []byte {
	var reply bytes.Buffer
	agent.ServeAgent(kr.NewSession(client), struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(request), &reply})
	if reply.Len() == 0 {
		return []byte{0, 0, 0, 1, 5} // SSH_AGENT_FAILURE
	}
	return reply.Bytes()
}

// List returns the unlocked keys: a locked key does not exist for clients.
func (s *Session) List() ([]*agent.Key, error) {
	kr := s.kr
	kr.mu.Lock()
	expired := kr.expire()
	var keys []*agent.Key
	for _, e := range kr.keys {
		if !e.backend.Unlocked() {
			continue
		}
		pub := e.backend.PublicKey()
		keys = append(keys, &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: e.backend.Comment()})
	}
	kr.mu.Unlock()
	if expired {
		kr.changed()
	}
	return keys, nil
}

func (s *Session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s *Session) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	kr := s.kr
	kr.mu.Lock()
	expired := kr.expire()
	e := kr.findBlob(key.Marshal())
	if e != nil && !e.backend.Unlocked() {
		e = nil
	}
	var info KeyInfo
	var id int
	var ask bool
	if e != nil {
		info, id, ask = kr.info(e), e.id, kr.policy.Confirm || e.confirm
	}
	kr.mu.Unlock()
	if expired {
		kr.changed()
	}
	if e == nil {
		return nil, errNoKey
	}

	ev := SignEvent{Request: s.describe(info, data)}
	if ask && (kr.Confirm == nil || !kr.Confirm(ev.Request)) {
		ev.Time, ev.Err = kr.now(), ErrDenied
		kr.signed(ev)
		return nil, ErrDenied
	}

	// The key can have been locked while the user was asked.
	var sig *ssh.Signature
	kr.mu.Lock()
	ev.Time, ev.Err = kr.now(), ErrLocked
	if e = kr.find(id); e != nil && e.backend.Unlocked() {
		if sig, ev.Err = e.backend.Sign(data, flags); ev.Err == nil {
			e.usedAt = ev.Time
		}
	}
	kr.mu.Unlock()
	kr.signed(ev)
	return sig, ev.Err
}

func (kr *Keyring) signed(ev SignEvent) {
	if kr.OnSign != nil {
		kr.OnSign(ev)
	}
}

// Add takes a key from a client ("ssh-add file"). A key whose file is in
// the list unlocks that entry; any other key stays until it is locked.
func (s *Session) Add(added agent.AddedKey) error {
	if len(added.ConstraintExtensions) > 0 {
		// Such as the destination constraints of "ssh-add -h". A key must
		// not be accepted without a restriction that was asked for.
		return errors.New("unsupported key constraint")
	}
	mem, err := newMemoryBackend(added)
	if err != nil {
		return err
	}
	if mem.PublicKey().Type() == "ssh-dss" {
		return errors.New("DSA keys are not supported")
	}
	kr := s.kr
	kr.mu.Lock()
	now := kr.now()
	e := kr.findBlob(mem.PublicKey().Marshal())
	switch {
	case e == nil:
		e = &entry{id: kr.nextID, backend: mem}
		kr.nextID++
		kr.keys = append(kr.keys, e)
		e.unlockedAt = now
	case e.backend.Unlocked():
		mem.Lock() // the key is there; only its constraints are replaced
	default:
		file, ok := e.backend.(*FileBackend)
		if !ok {
			kr.mu.Unlock()
			return errNoKey
		}
		if err := file.adopt(added.PrivateKey); err != nil {
			kr.mu.Unlock()
			return err
		}
		e.unlockedAt, e.usedAt = now, time.Time{}
	}
	e.confirm = added.ConfirmBeforeUse
	e.expires = time.Time{}
	if added.LifetimeSecs > 0 {
		e.expires = now.Add(time.Duration(added.LifetimeSecs) * time.Second)
	}
	kr.mu.Unlock()
	kr.changed()
	return nil
}

// Remove locks a key ("ssh-add -d"). A key file stays in the list.
func (s *Session) Remove(key ssh.PublicKey) error {
	kr := s.kr
	blob := key.Marshal()
	kr.mu.Lock()
	changed := kr.lockWhere(func(e *entry) bool {
		return bytes.Equal(e.backend.PublicKey().Marshal(), blob)
	})
	kr.mu.Unlock()
	if !changed {
		return errNoKey
	}
	kr.changed()
	return nil
}

// RemoveAll locks every key ("ssh-add -D").
func (s *Session) RemoveAll() error {
	s.kr.LockAll()
	return nil
}

// Lock locks every key ("ssh-add -x"). The passphrase is not kept: the keys
// are unlocked again from the tray icon, with their own passphrases.
func (s *Session) Lock(passphrase []byte) error {
	s.kr.LockAll()
	return nil
}

// Unlock is refused, see Lock.
func (s *Session) Unlock(passphrase []byte) error {
	return errors.New("unlock the keys from the tray icon")
}

// Signers is for programs that use an agent as a library, not for clients.
func (s *Session) Signers() ([]ssh.Signer, error) {
	return nil, errors.New("not supported")
}

// Extension handles session-bind and refuses every other extension.
func (s *Session) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != sessionBind {
		return nil, agent.ErrExtensionUnsupported
	}
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return nil, err
	}
	hostKey, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return nil, err
	}
	// The server signed the session identifier in the key exchange, which
	// proves that the session is with the owner of this host key.
	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return nil, err
	}
	if err := hostKey.Verify(msg.SessionID, &sig); err != nil {
		return nil, err
	}
	const maxBinds = 16 // what ssh-agent allows
	if len(s.binds) >= maxBinds {
		return nil, errors.New("too many session binds")
	}
	s.binds = append(s.binds, binding{sessionID: msg.SessionID, hostKey: hostKey, forwarding: msg.Forwarding})
	return nil, nil // SSH_AGENT_SUCCESS
}
