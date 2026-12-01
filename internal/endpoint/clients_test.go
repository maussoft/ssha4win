//go:build windows

package endpoint

// The pipe is tested here with the kinds of clients that connect to it.
// They differ in how they open the pipe and in whether they wait for a
// reply before they send the next request.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mevdschee/ssha4win/internal/sshagent"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// serial hides the Close method of a connection. agent.NewClient then makes
// a client that writes a request and reads its reply, and nothing else. For
// a connection with a Close method it starts a goroutine that reads replies
// ahead of the requests, which needs a handle that can read and write at
// the same time. A pipe that was opened as a file cannot do that on Windows:
// the request waits for the read, the read for a reply, and the client hangs.
// scp4win 0.3.9 hung that way in the login, after it had listed the keys.
type serial struct{ io.ReadWriter }

// servedPipe starts an agent with one unlocked key on a pipe of its own.
func servedPipe(t *testing.T) (name string, kr *sshagent.Keyring, pub ssh.PublicKey) {
	t.Helper()
	kr, pub = unlockedKeyring(t)
	name = testPipe(t)
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go Serve(l, kr)
	return name, kr, pub
}

// within runs a step of a test that hangs when it goes wrong.
func within(t *testing.T, what string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: no answer from the agent", what)
	}
}

// login uses the agent as a program does that logs in to a server: it lists
// the keys, talks to the server for a while and asks for signatures then,
// all on one connection.
func login(t *testing.T, c agent.Agent, pub ssh.PublicKey, pause time.Duration) {
	t.Helper()
	within(t, "list", func() error {
		keys, err := c.List()
		if err == nil && (len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), pub.Marshal())) {
			err = fmt.Errorf("keys: %v", keys)
		}
		return err
	})
	for range 2 {
		time.Sleep(pause)
		within(t, "sign", func() error {
			sig, err := c.Sign(pub, []byte("data"))
			if err != nil {
				return err
			}
			return pub.Verify([]byte("data"), sig)
		})
	}
	within(t, "list again", func() error {
		_, err := c.List()
		return err
	})
}

func TestLoginByEachKindOfClient(t *testing.T) {
	const pause = 300 * time.Millisecond

	// The pipe opened for overlapped I/O, by a client that reads ahead.
	t.Run("overlapped pipe", func(t *testing.T) {
		name, _, pub := servedPipe(t)
		conn, err := DialPipe(name)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		login(t, agent.NewClient(conn), pub, pause)
	})

	// The pipe opened as a file, by a client that does one thing at a time.
	t.Run("file", func(t *testing.T) {
		name, _, pub := servedPipe(t)
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		login(t, agent.NewClient(serial{f}), pub, pause)
	})

	// A file that Go opened for overlapped I/O, which it then does through
	// a completion port, by a client that reads ahead.
	t.Run("overlapped file", func(t *testing.T) {
		name, _, pub := servedPipe(t)
		f, err := os.OpenFile(name, os.O_RDWR|syscall.FILE_FLAG_OVERLAPPED, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		login(t, agent.NewClient(f), pub, pause)
	})
}

// TestIdleConnection keeps a connection open without using it. The agent
// has to keep waiting for the next request, however long that takes.
func TestIdleConnection(t *testing.T) {
	name, _, pub := servedPipe(t)
	conn, err := DialPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Other clients come and go in the meantime.
	stop := make(chan struct{})
	var others sync.WaitGroup
	others.Add(1)
	go func() {
		defer others.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if c, err := DialPipe(name); err == nil {
				agent.NewClient(serial{c}).List()
				c.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	login(t, agent.NewClient(conn), pub, 2*time.Second)
	close(stop)
	others.Wait()
}

// TestRequestsAhead sends requests before the replies to earlier ones were
// read, which the agent answers in the order of the requests.
func TestRequestsAhead(t *testing.T) {
	name, _, pub := servedPipe(t)

	// Three requests in one write: an unknown one between two lists.
	conn, err := DialPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const requestIdentities, identitiesAnswer, failure = 11, 12, 5
	list := []byte{0, 0, 0, 1, requestIdentities}
	unknown := []byte{0, 0, 0, 1, 200}
	within(t, "write", func() error {
		_, err := conn.Write(bytes.Join([][]byte{list, unknown, list}, nil))
		return err
	})
	for i, want := range []byte{identitiesAnswer, failure, identitiesAnswer} {
		within(t, fmt.Sprintf("reply %d", i+1), func() error {
			var size [4]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return err
			}
			reply := make([]byte, binary.BigEndian.Uint32(size[:]))
			if _, err := io.ReadFull(conn, reply); err != nil {
				return err
			}
			if len(reply) == 0 || reply[0] != want {
				return fmt.Errorf("message %d, want %d", reply[:1], want)
			}
			return nil
		})
	}

	// Many goroutines that sign on one connection.
	shared, err := DialPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	c := agent.NewClient(shared)
	within(t, "signatures on one connection", func() error {
		errs := make(chan error, 16)
		for i := range cap(errs) {
			go func() {
				data := fmt.Appendf(nil, "data %d", i)
				sig, err := c.Sign(pub, data)
				if err == nil {
					err = pub.Verify(data, sig) // a reply to another request would not fit
				}
				errs <- err
			}()
		}
		var failed error
		for range cap(errs) {
			failed = errors.Join(failed, <-errs)
		}
		return failed
	})
}

// TestAgentGoesAway is what a client sees when the agent ends: the end of
// the connection, and not a wait without end.
func TestAgentGoesAway(t *testing.T) {
	kr, pub := unlockedKeyring(t)
	name := testPipe(t)
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		accepted <- conn
		kr.Serve(conn, conn.Client())
	}()

	conn, err := DialPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	within(t, "sign", func() error {
		_, err := c.Sign(pub, []byte("data"))
		return err
	})
	(<-accepted).Close() // what Quit does to every connection, by ending the program
	within(t, "sign after the agent closed", func() error {
		if _, err := c.Sign(pub, []byte("data")); err == nil {
			return errors.New("signed without an agent")
		}
		return nil
	})
}
