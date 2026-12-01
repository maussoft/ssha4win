//go:build windows

package endpoint

// These tests need Windows or Wine:
//
//	GOOS=windows go test -c -o endpoint.test.exe ./internal/endpoint
//	wine endpoint.test.exe -test.v

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/mevdschee/ssha4win/internal/sshagent"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

// unlockedKeyring returns a keyring with one unlocked key, and that key.
func unlockedKeyring(t *testing.T) (*sshagent.Keyring, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	kr := sshagent.New()
	info, err := kr.AddFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Unlock(info.ID, nil); err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	return kr, pub
}

func signAndVerify(t *testing.T, c agent.Agent, pub ssh.PublicKey) {
	t.Helper()
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || ssh.FingerprintSHA256(keys[0]) != ssh.FingerprintSHA256(pub) {
		t.Fatalf("keys: %v", keys)
	}
	sig, err := c.Sign(pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
}

func testPipe(t *testing.T) string {
	return fmt.Sprintf(`\\.\pipe\ssha4win-test-%d-%s`, os.Getpid(), t.Name())
}

func TestPipe(t *testing.T) {
	kr, pub := unlockedKeyring(t)
	clients := make(chan string, 4)
	kr.OnSign = func(ev sshagent.SignEvent) { clients <- ev.Client }
	name := testPipe(t)
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	served := make(chan struct{})
	go func() {
		Serve(l, kr)
		close(served)
	}()

	// A second agent cannot take the same name. Wine lets it.
	if second, err := ListenPipe(name); err == nil && isWine() {
		second.Close()
	} else if !errors.Is(err, ErrPipeInUse) {
		t.Fatalf("second listener: %v", err)
	}

	for range 3 { // connections one after another, as ssh makes them
		conn, err := DialPipe(name)
		if err != nil {
			t.Fatal(err)
		}
		signAndVerify(t, agent.NewClient(conn), pub)
		conn.Close()
		exe, _ := os.Executable()
		if client := <-clients; client == "" {
			t.Log("the client of the pipe is not known (expected under Wine)")
		} else if !sameFile(client, exe) {
			t.Errorf("client %q, want %q", client, exe)
		}
	}

	// Opened as a file, by a client that does one request at a time (see
	// serial in clients_test.go for why it has to).
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	signAndVerify(t, agent.NewClient(serial{f}), pub)
	f.Close()

	// Several clients at the same time, one of which stays connected.
	idle, err := DialPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := DialPipe(name)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if _, err := agent.NewClient(conn).List(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	l.Close()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	// A read that waits ends when the connection is closed.
	read := make(chan error, 1)
	go func() {
		_, err := idle.Read(make([]byte, 1))
		read <- err
	}()
	time.Sleep(50 * time.Millisecond)
	idle.Close()
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) && err != io.EOF {
			t.Fatalf("read of a closed connection: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end a waiting Read")
	}
	// With the listener and every connection closed the pipe is gone.
	if _, err := DialPipe(name); err == nil {
		t.Fatal("the pipe is still there after Close")
	}
}

func sameFile(a, b string) bool {
	ia, err1 := os.Stat(a)
	ib, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ia, ib)
}

func TestRelay(t *testing.T) {
	kr, pub := unlockedKeyring(t)
	name := testPipe(t)
	l, err := ListenPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, kr)

	// The two pipes stand for the standard input and output of the relay.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Relay(name, inR, outW) }()
	signAndVerify(t, agent.NewClient(struct {
		io.Reader
		io.Writer
	}{outR, inW}), pub)
	inW.Close() // the end of standard input ends the relay
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("relay: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not end with its input")
	}

	if err := Relay(testPipe(t)+"-missing", inR, outW); err == nil {
		t.Fatal("relayed to a pipe that does not exist")
	}
}

var (
	procSendMessageW     = user32.NewProc("SendMessageW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostThreadMsgW   = user32.NewProc("PostThreadMessageW")
)

// pageantQuery is the client side, as PuTTY does it.
func pageantQuery(request []byte, id uintptr, size uint32) ([]byte, error) {
	name16, _ := syscall.UTF16PtrFromString(pageantName)
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(name16)))
	if hwnd == 0 {
		return nil, errors.New("no Pageant window")
	}
	mapName := fmt.Sprintf("PageantRequest%08x", windows.GetCurrentThreadId())
	map16, _ := syscall.UTF16PtrFromString(mapName)
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, size, map16)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return nil, err
	}
	defer windows.UnmapViewOfFile(addr)
	view := unsafe.Slice((*byte)(osPointer(addr)), size)
	copy(view, request)
	nameA := append([]byte(mapName), 0)
	cds := copyDataStruct{dwData: id, cbData: uint32(len(nameA)), lpData: uintptr(unsafe.Pointer(&nameA[0]))}
	if r, _, _ := procSendMessageW.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds))); r == 0 {
		return nil, errors.New("refused")
	}
	n := binary.BigEndian.Uint32(view)
	if uint64(n)+4 > uint64(size) {
		return nil, errors.New("reply too large")
	}
	return append([]byte(nil), view[:4+n]...), nil
}

func TestPageant(t *testing.T) {
	if PageantRunning() {
		t.Skip("a Pageant is running")
	}
	kr, pub := unlockedKeyring(t)
	clients := make(chan string, 4)

	// The window lives on a thread with a message loop.
	ready := make(chan error, 1)
	stopped := make(chan struct{})
	var thread uint32
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(stopped)
		thread = windows.GetCurrentThreadId()
		p, err := StartPageant(func(request []byte, client string) []byte {
			clients <- client
			return kr.Handle(request, client)
		})
		if err == nil {
			if _, again := StartPageant(nil); !errors.Is(again, ErrPageantRunning) {
				err = fmt.Errorf("second Pageant: %v", again)
			}
		}
		ready <- err
		if err != nil {
			return
		}
		defer p.Close()
		var msg [48]byte // MSG
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	defer func() {
		procPostThreadMsgW.Call(uintptr(thread), 0x0012, 0, 0) // WM_QUIT
		<-stopped
		if PageantRunning() {
			t.Error("the Pageant window is still there")
		}
	}()

	const requestIdentities, identitiesAnswer, failure = 11, 12, 5
	list := []byte{0, 0, 0, 1, requestIdentities}
	for _, size := range []uint32{8192, 262144} { // old and new PuTTY
		reply, err := pageantQuery(list, pageantCopyID, size)
		if err != nil {
			t.Fatal(err)
		}
		if reply[4] != identitiesAnswer || len(reply) < len(pub.Marshal()) {
			t.Fatalf("reply to a list request: %x", reply)
		}
		<-clients
	}

	// A whole conversation, through the agent client.
	signAndVerify(t, agent.NewClient(&pageantConn{}), pub)

	// Requests that are not answered or get a failure.
	if _, err := pageantQuery(list, 0x1234, 8192); err == nil {
		t.Error("answered a message that is not for Pageant")
	}
	for name, request := range map[string][]byte{
		"empty":    {0, 0, 0, 0},
		"too long": {0, 0, 0x40, 0, requestIdentities},
	} {
		reply, err := pageantQuery(request, pageantCopyID, 8192)
		if err != nil || len(reply) != 5 || reply[4] != failure {
			t.Errorf("%s: %x, %v", name, reply, err)
		}
	}
}

// pageantConn makes a stream of the one-request-at-a-time exchange, for the
// agent client.
type pageantConn struct{ request, reply []byte }

func (p *pageantConn) Write(b []byte) (int, error) {
	p.request = append(p.request, b...)
	if len(p.request) >= 4 && len(p.request) >= 4+int(binary.BigEndian.Uint32(p.request)) {
		reply, err := pageantQuery(p.request, pageantCopyID, 262144)
		p.request = nil
		if err != nil {
			return 0, err
		}
		p.reply = append(p.reply, reply...)
	}
	return len(b), nil
}

func (p *pageantConn) Read(b []byte) (int, error) {
	if len(p.reply) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.reply)
	p.reply = p.reply[n:]
	return n, nil
}
