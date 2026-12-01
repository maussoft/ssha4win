//go:build !windows

package sshagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestOpenSSH lets the ssh and ssh-add of this computer talk to the agent
// over a Unix socket, which carries the same protocol as the named pipe on
// Windows. It is skipped where OpenSSH is not installed.
func TestOpenSSH(t *testing.T) {
	for _, tool := range []string{"ssh", "ssh-add"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	dir, err := os.MkdirTemp("", "ssha") // t.TempDir is too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	knownHosts := filepath.Join(dir, "known_hosts")

	kr := New()
	kr.KnownHost = func(k ssh.PublicKey) string { return LookupHost([]string{knownHosts}, k) }
	events := make(chan SignEvent, 16)
	kr.OnSign = func(ev SignEvent) { events <- ev }
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				kr.Serve(conn, "ssh")
				conn.Close()
			}()
		}
	}()
	run := func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock, "SSH_ASKPASS_REQUIRE=never")
		cmd.Stdin = nil
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	path, pub := writeKey(t, dir, "id_ed25519", "secret", nil)
	info := mustAdd(t, kr, path)

	// Locked: the agent has no keys for ssh-add.
	if out, err := run("ssh-add", "-l"); err == nil || !strings.Contains(out, "no identities") {
		t.Fatalf("ssh-add -l with a locked key: %q, %v", out, err)
	}
	if err := kr.Unlock(info.ID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	out, err := run("ssh-add", "-l")
	if err != nil || !strings.Contains(out, info.Fingerprint) || !strings.Contains(out, "me@test") {
		t.Fatalf("ssh-add -l: %q, %v", out, err)
	}

	// A login with the real ssh, to a server that accepts the key.
	addr := testServer(t, pub)
	host, port, _ := net.SplitHostPort(addr)
	out, err = run("ssh", "-F", "/dev/null", "-p", port,
		"-o", "IdentityAgent="+sock, "-o", "IdentityFile=/dev/null",
		"-o", "UserKnownHostsFile="+knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=publickey", "git@"+host, "true")
	if err != nil {
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	select {
	case ev := <-events:
		// ssh 8.9 and later tells which server it is; older ones only the user.
		want := "Log in as git on " + addr
		if ev.Err != nil || (ev.What() != want && ev.What() != "Log in as git") {
			t.Fatalf("event of the login: %q, %v", ev.What(), ev.Err)
		}
		t.Logf("ssh asked to: %s", ev.What())
	default:
		t.Fatal("ssh logged in without the agent")
	}

	// ssh-add with a file: the key of a file in the list unlocks that
	// entry, another key is added until it is locked.
	kr.LockAll()
	other, _ := writeKey(t, dir, "other", "", nil)
	if out, err := run("ssh-add", other); err != nil {
		t.Fatalf("ssh-add file: %q, %v", out, err)
	}
	keys := kr.Keys()
	if len(keys) != 2 || keys[0].Unlocked || !keys[1].Unlocked || keys[1].Path != "" {
		t.Fatalf("after ssh-add: %+v", keys)
	}
	if out, err := run("ssh-add", "-D"); err != nil {
		t.Fatalf("ssh-add -D: %q, %v", out, err)
	}
	if keys = kr.Keys(); len(keys) != 1 || keys[0].Unlocked {
		t.Fatalf("after ssh-add -D: %+v", keys)
	}
	// ssh-add -h asks for a constraint that this agent does not have.
	if out, err := run("ssh-add", "-h", "example.com", other); err == nil {
		t.Fatalf("ssh-add -h was accepted: %q", out)
	}
	if len(kr.Keys()) != 1 {
		t.Fatal("a key with a constraint that is not kept is in the list")
	}
}

// testServer is an SSH server that lets one key in and runs nothing.
func testServer(t *testing.T, authorized ssh.PublicKey) string {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						nc.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, reqs, err := nc.Accept()
					if err != nil {
						return
					}
					for req := range reqs {
						req.Reply(req.Type == "exec", nil)
						if req.Type == "exec" {
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							ch.Close()
						}
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}
