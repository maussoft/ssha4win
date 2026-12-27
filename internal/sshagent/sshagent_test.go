package sshagent

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// writeKey writes a new key file as ssh-keygen does, with its .pub file,
// and returns its path and public key.
func writeKey(t *testing.T, dir, name, passphrase string, key crypto.Signer) (string, ssh.PublicKey) {
	t.Helper()
	if key == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = priv
	}
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "me@test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "me@test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " me@test\n"
	if err := os.WriteFile(path+".pub", []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

// connect returns an agent client that talks to the keyring as ssh does.
func connect(t *testing.T, kr *Keyring) agent.ExtendedAgent {
	t.Helper()
	server, client := net.Pipe()
	go kr.Serve(server, "test.exe")
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return agent.NewClient(client)
}

func listed(t *testing.T, c agent.Agent) []string {
	t.Helper()
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range keys {
		out = append(out, ssh.FingerprintSHA256(k))
	}
	return out
}

func mustAdd(t *testing.T, kr *Keyring, path string) KeyInfo {
	t.Helper()
	info, err := kr.AddFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestFileKey(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	kr := New()
	changes := 0
	kr.OnChange = func() { changes++ }
	info := mustAdd(t, kr, path)
	if info.Unlocked || info.Encrypted || info.Type != "ED25519" || info.Name != "id_ed25519" ||
		info.Fingerprint != ssh.FingerprintSHA256(pub) || info.Comment != "me@test" || info.Path != path {
		t.Fatalf("info of a new key: %+v", info)
	}
	c := connect(t, kr)
	if got := listed(t, c); len(got) != 0 {
		t.Fatalf("a locked key is listed: %v", got)
	}
	if _, err := c.Sign(pub, []byte("data")); err == nil {
		t.Fatal("signed with a locked key")
	}

	if err := kr.Unlock(info.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got := listed(t, c); len(got) != 1 || got[0] != info.Fingerprint {
		t.Fatalf("list after unlock: %v", got)
	}
	sig, err := c.Sign(pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
	if total, unlocked := kr.Counts(); total != 1 || unlocked != 1 {
		t.Fatalf("counts: %d, %d", total, unlocked)
	}

	kr.Lock(info.ID)
	if got := listed(t, c); len(got) != 0 {
		t.Fatalf("list after lock: %v", got)
	}
	if _, err := c.Sign(pub, []byte("data")); err == nil {
		t.Fatal("signed after lock")
	}
	if keys := kr.Keys(); len(keys) != 1 || keys[0].Unlocked {
		t.Fatalf("a locked key file must stay in the list: %+v", keys)
	}
	if changes != 3 { // added, unlocked, locked
		t.Fatalf("OnChange was called %d times", changes)
	}
}

func TestEncryptedKey(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "work", "secret", nil)
	kr := New()
	info := mustAdd(t, kr, path)
	// The OpenSSH format keeps the public key outside the encryption.
	if !info.Encrypted || info.Unlocked || info.Fingerprint != ssh.FingerprintSHA256(pub) {
		t.Fatalf("info of an encrypted key: %+v", info)
	}
	for _, wrong := range []string{"", "Secret", "secret "} {
		if err := kr.Unlock(info.ID, []byte(wrong)); !errors.Is(err, ErrPassphrase) {
			t.Fatalf("passphrase %q: %v", wrong, err)
		}
	}
	if err := kr.Unlock(info.ID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	c := connect(t, kr)
	sig, err := c.Sign(pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestLockWipesTheKey(t *testing.T) {
	path, _ := writeKey(t, t.TempDir(), "id_ed25519", "secret", nil)
	b, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if b.key != nil {
		t.Fatal("a key is in memory before it is unlocked")
	}
	if err := b.Unlock([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	var secret []byte
	switch k := b.key.(type) {
	case ed25519.PrivateKey:
		secret = k
	case *ed25519.PrivateKey:
		secret = *k
	default:
		t.Fatalf("key type %T", b.key)
	}
	if bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("no key to wipe")
	}
	b.Lock()
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("the key is still in memory after Lock")
	}
	if b.key != nil || b.signer != nil || b.Unlocked() {
		t.Fatal("the backend is not locked")
	}
}

func TestWipeRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	d, p := key.D.Bits(), key.Primes[0].Bits()
	wipe(key)
	for _, words := range [][]uintptr{asUintptrs(d), asUintptrs(p)} {
		for _, w := range words {
			if w != 0 {
				t.Fatal("the key is still in memory after wipe")
			}
		}
	}
}

func asUintptrs[T ~uint | ~uintptr](words []T) []uintptr {
	out := make([]uintptr, len(words))
	for i, w := range words {
		out[i] = uintptr(w)
	}
	return out
}

func TestRSAFlags(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path, pub := writeKey(t, t.TempDir(), "id_rsa", "", key)
	kr := New()
	info := mustAdd(t, kr, path)
	if info.Type != "RSA" {
		t.Fatalf("type %q", info.Type)
	}
	if err := kr.Unlock(info.ID, nil); err != nil {
		t.Fatal(err)
	}
	c := connect(t, kr)
	for flags, format := range map[agent.SignatureFlags]string{
		0:                            ssh.KeyAlgoRSA,
		agent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256,
		agent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512,
	} {
		sig, err := c.SignWithFlags(pub, []byte("data"), flags)
		if err != nil {
			t.Fatal(err)
		}
		if sig.Format != format {
			t.Errorf("flags %d: signature format %s, want %s", flags, sig.Format, format)
		}
		if err := pub.Verify([]byte("data"), sig); err != nil {
			t.Errorf("flags %d: %v", flags, err)
		}
	}
}

func TestFilesThatAreNotKeys(t *testing.T) {
	dir := t.TempDir()
	path, _ := writeKey(t, dir, "id_ed25519", "", nil)
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kr := New()
	for file, want := range map[string]string{
		path + ".pub": "public key",
		write("key.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n"): "PuTTY",
		write("notes.txt", "hello"):   "not a private key",
		dir:                           "not a private key",
		filepath.Join(dir, "missing"): "not there",
	} {
		_, err := kr.AddFile(file)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error with %q", filepath.Base(file), err, want)
		}
	}
	if len(kr.Keys()) != 0 {
		t.Fatal("a file that is not a key is in the list")
	}

	first := mustAdd(t, kr, path)
	again, err := kr.AddFile(path)
	if !errors.Is(err, ErrDuplicate) || again.ID != first.ID {
		t.Fatalf("the same file twice: %+v, %v", again, err)
	}
	// The same key under another file name.
	data, _ := os.ReadFile(path)
	if _, err := kr.AddFile(write("copy", string(data))); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a copy of a key in the list: %v", err)
	}
}

func TestNamesOfFilesWithTheSameName(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "home"), 0o700)
	os.Mkdir(filepath.Join(dir, "work"), 0o700)
	a, _ := writeKey(t, filepath.Join(dir, "home"), "id_ed25519", "", nil)
	b, _ := writeKey(t, filepath.Join(dir, "work"), "id_ed25519", "", nil)
	kr := New()
	mustAdd(t, kr, a)
	mustAdd(t, kr, b)
	keys := kr.Keys()
	if keys[0].Name != filepath.Join("home", "id_ed25519") || keys[1].Name != filepath.Join("work", "id_ed25519") {
		t.Fatalf("names: %q, %q", keys[0].Name, keys[1].Name)
	}
	if got := kr.Paths(); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("paths: %v", got)
	}
	kr.Remove(keys[0].ID)
	if keys = kr.Keys(); len(keys) != 1 || keys[0].Name != "id_ed25519" {
		t.Fatalf("after remove: %+v", keys)
	}
}

// clock is a clock that a test moves by hand.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func TestIdleLock(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	kr := New()
	kr.Now = clk.now
	kr.SetPolicy(Policy{IdleLock: 10 * time.Minute})
	info := mustAdd(t, kr, path)
	kr.Unlock(info.ID, nil)
	c := connect(t, kr)

	clk.add(9 * time.Minute)
	if _, err := c.Sign(pub, []byte("x")); err != nil { // a use starts the time again
		t.Fatal(err)
	}
	clk.add(9 * time.Minute)
	kr.Expire()
	if _, unlocked := kr.Counts(); unlocked != 1 {
		t.Fatal("locked 9 minutes after the last use")
	}
	clk.add(time.Minute)
	// Not waiting for Expire: a request sees that the time is up.
	if _, err := c.Sign(pub, []byte("x")); err == nil {
		t.Fatal("signed 10 minutes after the last use")
	}
	if _, unlocked := kr.Counts(); unlocked != 0 {
		t.Fatal("not locked after 10 minutes without use")
	}
}

func TestMaxLife(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	kr := New()
	kr.Now = clk.now
	kr.SetPolicy(Policy{MaxLife: time.Hour})
	info := mustAdd(t, kr, path)
	kr.Unlock(info.ID, nil)
	c := connect(t, kr)
	for range 5 { // using the key does not make it live longer
		clk.add(11 * time.Minute)
		if _, err := c.Sign(pub, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	changed := false
	kr.OnChange = func() { changed = true }
	clk.add(5 * time.Minute)
	kr.Expire()
	if _, unlocked := kr.Counts(); unlocked != 0 || !changed {
		t.Fatal("not locked an hour after unlocking")
	}
	// Unlocking again starts a new hour.
	kr.Unlock(info.ID, nil)
	clk.add(59 * time.Minute)
	kr.Expire()
	if _, unlocked := kr.Counts(); unlocked != 1 {
		t.Fatal("locked within the hour")
	}
}

func TestConfirm(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	kr := New()
	var events []SignEvent
	kr.OnSign = func(ev SignEvent) { events = append(events, ev) }
	info := mustAdd(t, kr, path)
	kr.Unlock(info.ID, nil)
	c := connect(t, kr)

	// Consent is needed, but there is nobody to ask.
	kr.SetPolicy(Policy{Confirm: true})
	if _, err := c.Sign(pub, []byte("x")); err == nil {
		t.Fatal("signed without consent")
	}

	var asked []Request
	allow := false
	kr.Confirm = func(r Request) bool {
		asked = append(asked, r)
		return allow
	}
	if _, err := c.Sign(pub, []byte("x")); err == nil {
		t.Fatal("signed although the user said no")
	}
	allow = true
	if _, err := c.Sign(pub, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0].Key.ID != info.ID || asked[0].Client != "test.exe" {
		t.Fatalf("asked: %+v", asked)
	}
	if len(events) != 3 || !errors.Is(events[0].Err, ErrDenied) || !errors.Is(events[1].Err, ErrDenied) || events[2].Err != nil {
		t.Fatalf("events: %+v", events)
	}

	// A key that is locked while the user thinks is not used.
	kr.Confirm = func(Request) bool {
		kr.LockAll()
		return true
	}
	if _, err := c.Sign(pub, []byte("x")); err == nil {
		t.Fatal("signed with a key that was locked during the question")
	}

	// Without the policy nobody is asked.
	kr.SetPolicy(Policy{})
	kr.Unlock(info.ID, nil)
	kr.Confirm = func(Request) bool {
		t.Error("asked without a reason")
		return false
	}
	if _, err := c.Sign(pub, []byte("x")); err != nil {
		t.Fatal(err)
	}
}

func TestSshAdd(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	kr := New()
	kr.Now = clk.now
	c := connect(t, kr)

	// A key that is in no file: it is listed until it is locked.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv, Comment: "from ssh-add"}); err != nil {
		t.Fatal(err)
	}
	keys := kr.Keys()
	if len(keys) != 1 || !keys[0].Unlocked || keys[0].Path != "" || keys[0].Name != "from ssh-add" || keys[0].Type != "ED25519" {
		t.Fatalf("after ssh-add: %+v", keys)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	if _, err := c.Sign(pub, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(pub); err != nil { // ssh-add -d
		t.Fatal(err)
	}
	if len(kr.Keys()) != 0 {
		t.Fatal("a removed key that has no file is still in the list")
	}
	if err := c.Remove(pub); err == nil {
		t.Fatal("removed a key that is not there")
	}

	// A key whose file is in the list: ssh-add unlocks that entry.
	_, filePriv, _ := ed25519.GenerateKey(rand.Reader)
	path, filePub := writeKey(t, dir, "id_ed25519", "secret", filePriv)
	info := mustAdd(t, kr, path)
	if err := c.Add(agent.AddedKey{PrivateKey: filePriv, Comment: "x", LifetimeSecs: 60}); err != nil {
		t.Fatal(err)
	}
	keys = kr.Keys()
	if len(keys) != 1 || keys[0].ID != info.ID || !keys[0].Unlocked || keys[0].Path != path {
		t.Fatalf("ssh-add of a key in the list: %+v", keys)
	}
	if _, err := c.Sign(filePub, []byte("x")); err != nil {
		t.Fatal(err)
	}
	clk.add(61 * time.Second) // ssh-add -t 60
	kr.Expire()
	if keys = kr.Keys(); len(keys) != 1 || keys[0].Unlocked {
		t.Fatalf("after the lifetime: %+v", keys)
	}
	// And the passphrase unlocks it again.
	if err := kr.Unlock(info.ID, []byte("secret")); err != nil {
		t.Fatal(err)
	}

	// ssh-add -c asks, also without the policy.
	asked := 0
	kr.Confirm = func(Request) bool { asked++; return true }
	c.Add(agent.AddedKey{PrivateKey: priv, ConfirmBeforeUse: true})
	if _, err := c.Sign(pub, []byte("x")); err != nil || asked != 1 {
		t.Fatalf("ssh-add -c: asked %d times, %v", asked, err)
	}
	if _, err := c.Sign(filePub, []byte("x")); err != nil || asked != 1 {
		t.Fatalf("asked for a key without -c: %d, %v", asked, err)
	}

	// A constraint that the agent cannot keep is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	err := c.Add(agent.AddedKey{PrivateKey: other, ConstraintExtensions: []agent.ConstraintExtension{
		{ExtensionName: "restrict-destination-v00@openssh.com", ExtensionDetails: []byte{0, 0, 0, 0}}}})
	if err == nil {
		t.Fatal("accepted a key with an unknown constraint")
	}

	// ssh-add -D and ssh-add -x lock everything; -X cannot unlock.
	if err := c.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if keys = kr.Keys(); len(keys) != 1 || keys[0].Unlocked {
		t.Fatalf("after ssh-add -D: %+v", keys)
	}
	kr.Unlock(info.ID, []byte("secret"))
	if err := c.Lock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if _, unlocked := kr.Counts(); unlocked != 0 {
		t.Fatal("ssh-add -x did not lock")
	}
	if err := c.Unlock([]byte("pw")); err == nil {
		t.Fatal("ssh-add -X unlocked")
	}
}

// loginData is what ssh asks the agent to sign for public key
// authentication, bound to the server's host key or not.
func loginData(sessionID []byte, user string, key ssh.PublicKey, hostKey ssh.PublicKey) []byte {
	method := methodPublicKey
	if hostKey != nil {
		method = methodHostBound
	}
	data := ssh.Marshal(struct {
		Session []byte
		Type    byte
		User    string
		Service string
		Method  string
		HasSig  bool
		Algo    string
		PubKey  []byte
	}{sessionID, msgUserAuthRequest, user, "ssh-connection", method, true, key.Type(), key.Marshal()})
	if hostKey != nil {
		data = append(data, ssh.Marshal(struct{ HostKey []byte }{hostKey.Marshal()})...)
	}
	return data
}

func TestParseSignData(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(priv.Public())
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewPublicKey(hostPriv.Public())
	session := []byte("0123456789abcdef0123456789abcdef")

	d := parseSignData(loginData(session, "git", key, nil))
	if d.purpose != PurposeLogin || d.user != "git" || !bytes.Equal(d.sessionID, session) || d.hostKey != nil {
		t.Fatalf("login: %+v", d)
	}
	d = parseSignData(loginData(session, "root", key, host))
	if d.purpose != PurposeLogin || d.user != "root" || !bytes.Equal(d.hostKey, host.Marshal()) {
		t.Fatalf("hostbound login: %+v", d)
	}
	sshsig := append([]byte(sshsigMagic), ssh.Marshal(struct{ Namespace, Reserved, Hash, Digest string }{"git", "", "sha512", "digest"})...)
	if d = parseSignData(sshsig); d.purpose != PurposeSignature || d.namespace != "git" {
		t.Fatalf("sshsig: %+v", d)
	}
	login := loginData(session, "git", key, nil)
	for name, data := range map[string][]byte{
		"empty":     nil,
		"text":      []byte("hello world"),
		"truncated": login[:len(login)-3],
		"trailing":  append(bytes.Clone(login), 0),
		"sshsig":    []byte(sshsigMagic + "junk"),
	} {
		if d := parseSignData(data); d.purpose != PurposeUnknown {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestWhat(t *testing.T) {
	for want, r := range map[string]Request{
		"Log in as git on github.com":                 {Purpose: PurposeLogin, User: "git", Host: "github.com", HostKey: "SHA256:x"},
		"Log in as git on a server with key SHA256:x": {Purpose: PurposeLogin, User: "git", HostKey: "SHA256:x"},
		"Log in as git":                               {Purpose: PurposeLogin, User: "git"},
		"Sign a Git commit or tag":                    {Purpose: PurposeSignature, Namespace: "git"},
		`Sign data for "mail"`:                        {Purpose: PurposeSignature, Namespace: "mail"},
		"Sign data of an unknown kind":                {},
	} {
		if got := r.What(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestLookupHost(t *testing.T) {
	newKey := func() ssh.PublicKey {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		pub, _ := ssh.NewPublicKey(priv.Public())
		return pub
	}
	line := func(hosts string, k ssh.PublicKey) string {
		return hosts + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	github, port, hashed, revoked, pattern, unknown := newKey(), newKey(), newKey(), newKey(), newKey(), newKey()
	file := filepath.Join(t.TempDir(), "known_hosts")
	content := strings.Join([]string{
		"# a comment",
		"",
		"this line is not an entry at all with far too many words in it",
		line("|1|c2FsdA==|aGFzaA==", hashed),
		line("@revoked bad.example.com", revoked),
		line("*.example.com,server.example.com", pattern) + " a comment with spaces",
		line("github.com,140.82.121.4", github),
		line("[git.example.com]:2222", port),
	}, "\r\n")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(t.TempDir(), "missing"), file}
	for want, key := range map[string]ssh.PublicKey{
		"github.com":           github,
		"git.example.com:2222": port,
		"server.example.com":   pattern,
	} {
		if got := LookupHost(files, key); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	for name, key := range map[string]ssh.PublicKey{"hashed": hashed, "revoked": revoked, "unknown": unknown} {
		if got := LookupHost(files, key); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// bindMessage is the session-bind request of ssh for a session with a
// server that has this host key.
func bindMessage(t *testing.T, host ssh.Signer, sessionID []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := host.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{host.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding})
}

func TestSessionBind(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	hostSigner := func() ssh.Signer {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s
	}
	github, jump, other := hostSigner(), hostSigner(), hostSigner()
	names := map[string]string{
		ssh.FingerprintSHA256(github.PublicKey()): "github.com",
		ssh.FingerprintSHA256(jump.PublicKey()):   "jump.example.com",
	}
	kr := New()
	kr.KnownHost = func(k ssh.PublicKey) string { return names[ssh.FingerprintSHA256(k)] }
	var mu sync.Mutex
	var last SignEvent
	kr.OnSign = func(ev SignEvent) {
		mu.Lock()
		last = ev
		mu.Unlock()
	}
	info := mustAdd(t, kr, path)
	kr.Unlock(info.ID, nil)
	sign := func(c agent.ExtendedAgent, data []byte) Request {
		t.Helper()
		if _, err := c.Sign(pub, data); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return last.Request
	}
	session := []byte("session identifier of the first")

	// Without a bind the agent only knows the user.
	c := connect(t, kr)
	if r := sign(c, loginData(session, "git", pub, nil)); r.What() != "Log in as git" || r.Forwarded != "" {
		t.Fatalf("no bind: %q %+v", r.What(), r)
	}
	// After the bind it knows the server of that session.
	if _, err := c.Extension(sessionBind, bindMessage(t, github, session, false)); err != nil {
		t.Fatal(err)
	}
	if r := sign(c, loginData(session, "git", pub, nil)); r.What() != "Log in as git on github.com" {
		t.Fatalf("bound: %q", r.What())
	}
	// But not of another session.
	if r := sign(c, loginData([]byte("another session"), "git", pub, nil)); r.What() != "Log in as git" {
		t.Fatalf("another session: %q", r.What())
	}
	// A hostbound request names the server itself; one that is not in
	// known_hosts is shown by its key.
	r := sign(c, loginData(session, "me", pub, other.PublicKey()))
	if want := "Log in as me on a server with key " + ssh.FingerprintSHA256(other.PublicKey()); r.What() != want {
		t.Fatalf("hostbound: %q, want %q", r.What(), want)
	}

	// An agent connection that ssh forwards to a server.
	c = connect(t, kr)
	if _, err := c.Extension(sessionBind, bindMessage(t, jump, session, true)); err != nil {
		t.Fatal(err)
	}
	second := []byte("session identifier of the second")
	if _, err := c.Extension(sessionBind, bindMessage(t, github, second, false)); err != nil {
		t.Fatal(err)
	}
	r = sign(c, loginData(second, "git", pub, nil))
	if r.What() != "Log in as git on github.com" || r.Forwarded != "jump.example.com" {
		t.Fatalf("forwarded: %q via %q", r.What(), r.Forwarded)
	}

	// A bind with a signature of another key proves nothing.
	c = connect(t, kr)
	forged := bindMessage(t, other, session, false)
	forged = bytes.Replace(forged, other.PublicKey().Marshal(), github.PublicKey().Marshal(), 1)
	if _, err := c.Extension(sessionBind, forged); err == nil {
		t.Fatal("accepted a bind with a wrong signature")
	}
	if r := sign(c, loginData(session, "git", pub, nil)); r.Host != "" {
		t.Fatalf("host after a forged bind: %q", r.Host)
	}
	if _, err := c.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("unknown extension: %v", err)
	}
}

func TestHandle(t *testing.T) {
	path, pub := writeKey(t, t.TempDir(), "id_ed25519", "", nil)
	kr := New()
	info := mustAdd(t, kr, path)
	kr.Unlock(info.ID, nil)

	const requestIdentities, identitiesAnswer, failure = 11, 12, 5
	reply := kr.Handle([]byte{0, 0, 0, 1, requestIdentities}, "putty.exe")
	if len(reply) < 9 || reply[4] != identitiesAnswer || !bytes.Contains(reply, pub.Marshal()) {
		t.Fatalf("reply to a list request: %x", reply)
	}
	if n := int(reply[0])<<24 | int(reply[1])<<16 | int(reply[2])<<8 | int(reply[3]); n != len(reply)-4 {
		t.Fatalf("length %d in front of %d bytes", n, len(reply)-4)
	}
	for name, request := range map[string][]byte{
		"empty":     nil,
		"no length": {11},
		"truncated": {0, 0, 0, 9, 11},
		"unknown":   {0, 0, 0, 1, 200},
	} {
		reply := kr.Handle(request, "putty.exe")
		if !bytes.Equal(reply, []byte{0, 0, 0, 1, failure}) {
			t.Errorf("%s: reply %x", name, reply)
		}
	}
}

func TestRestore(t *testing.T) {
	dir := t.TempDir()
	present, _ := writeKey(t, dir, "id_ed25519", "", nil)
	later := filepath.Join(dir, "usb", "id_work")
	kr := New()
	kr.Restore([]string{present, later, present, later})
	keys := kr.Keys()
	if len(keys) != 2 || keys[0].Type != "ED25519" || keys[1].Name != "id_work" || keys[1].Type != "" || keys[1].Unlocked {
		t.Fatalf("restored: %+v", keys)
	}
	if got := kr.Paths(); len(got) != 2 || got[1] != later {
		t.Fatalf("a file that is missing must stay in the list: %v", got)
	}
	if err := kr.Unlock(keys[1].ID, nil); err == nil || errors.Is(err, ErrPassphrase) {
		t.Fatalf("unlock of a missing file: %v", err)
	}
	// The drive is connected.
	os.Mkdir(filepath.Join(dir, "usb"), 0o700)
	_, pub := writeKey(t, filepath.Join(dir, "usb"), "id_work", "secret", nil)
	if err := kr.Unlock(keys[1].ID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if keys = kr.Keys(); !keys[1].Unlocked || keys[1].Fingerprint != ssh.FingerprintSHA256(pub) || !keys[1].Encrypted {
		t.Fatalf("after unlock: %+v", keys[1])
	}
}

func TestAddBackend(t *testing.T) {
	kr := New()
	changes := 0
	kr.OnChange = func() { changes++ }
	k := kr.AddBackend("/home/sam/.ssh/id_demo", &FileBackend{path: "/home/sam/.ssh/id_demo"})
	if k.Name != "id_demo" || k.Unlocked || changes != 1 {
		t.Errorf("%+v after %d changes", k, changes)
	}
	kr.LockAll()
	if len(kr.Keys()) != 1 {
		t.Error("locking took the key out of the list")
	}
}
