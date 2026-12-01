//go:build windows

// Package endpoint has the ways in which SSH clients reach the agent on
// Windows: the named pipe of OpenSSH, the window of PuTTY's Pageant and a
// relay that brings the pipe to WSL.
package endpoint

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
	"unsafe"

	"github.com/mevdschee/ssha4win/internal/sshagent"
	"golang.org/x/sys/windows"
)

// PipeName is where ssh.exe, Git for Windows and VS Code look for an agent.
// The "OpenSSH Authentication Agent" service of Windows listens there too,
// when it runs.
const PipeName = `\\.\pipe\openssh-ssh-agent`

// ErrPipeInUse tells that another agent has the pipe.
var ErrPipeInUse = errors.New("another SSH agent is using the pipe")

const pipeBuffer = 64 << 10

// The pipe is served with overlapped I/O that waits on events. That is the
// oldest way Windows has for it, and unlike completion ports it also works
// in Wine, where run.sh tries the program.

// Listener accepts the clients of a named pipe.
type Listener struct {
	name *uint16
	sa   *windows.SecurityAttributes
	stop windows.Handle // event, set by Close

	accept sync.Mutex // held by Accept, and by Close to wait for it
	mu     sync.Mutex
	next   windows.Handle // the instance of the pipe that the next client gets
	closed bool
}

// ListenPipe creates the pipe. Only the user who runs the program can
// connect to it, and only from this computer.
func ListenPipe(name string) (*Listener, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// A protected DACL with one entry: all access for the user.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	l := &Listener{sa: &windows.SecurityAttributes{SecurityDescriptor: sd}}
	l.sa.Length = uint32(unsafe.Sizeof(*l.sa))
	if l.name, err = windows.UTF16PtrFromString(name); err != nil {
		return nil, err
	}
	if l.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil, err
	}
	// The first instance fails when the pipe exists, so no two programs
	// answer on the same name without knowing it.
	l.next, err = l.instance(true)
	if err != nil {
		windows.CloseHandle(l.stop)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, ErrPipeInUse
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return l, nil
}

func (l *Listener) instance(first bool) (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(l.name, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, pipeBuffer, pipeBuffer, 0, l.sa)
}

// Accept waits for the next client. It returns net.ErrClosed after Close.
func (l *Listener) Accept() (*Conn, error) {
	l.accept.Lock()
	defer l.accept.Unlock()
	for {
		l.mu.Lock()
		h, closed := l.next, l.closed
		l.next = windows.InvalidHandle
		l.mu.Unlock()
		if closed {
			if h != windows.InvalidHandle {
				windows.CloseHandle(h)
			}
			return nil, net.ErrClosed
		}
		if h == windows.InvalidHandle { // making it failed after the last client
			var err error
			if h, err = l.instance(false); err != nil {
				return nil, err
			}
		}
		err := l.connect(h)
		if err == nil {
			// The next instance is there before this client is served, so
			// that the pipe always has a listener.
			next, _ := l.instance(false)
			l.mu.Lock()
			l.next = next
			l.mu.Unlock()
			return newConn(h)
		}
		windows.CloseHandle(h)
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		if !errors.Is(err, windows.ERROR_NO_DATA) { // a client that came and went
			return nil, err
		}
	}
}

// connect waits until a client has opened this instance of the pipe.
func (l *Listener) connect(h windows.Handle) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	o := &windows.Overlapped{HEvent: event}
	err = windows.ConnectNamedPipe(h, o)
	if err == windows.ERROR_IO_PENDING {
		if which, _ := windows.WaitForMultipleObjects([]windows.Handle{event, l.stop}, false, windows.INFINITE); which != windows.WAIT_OBJECT_0 {
			windows.CancelIoEx(h, o)
		}
		var n uint32
		if err = windows.GetOverlappedResult(h, o, &n, true); err == windows.ERROR_OPERATION_ABORTED {
			return net.ErrClosed
		}
	}
	if err == windows.ERROR_PIPE_CONNECTED { // the client was there first
		return nil
	}
	return err
}

// Close stops Accept and removes the pipe. Connections that are open stay
// open.
func (l *Listener) Close() error {
	l.mu.Lock()
	already := l.closed
	l.closed = true
	l.mu.Unlock()
	if already {
		return nil
	}
	windows.SetEvent(l.stop)
	l.accept.Lock() // an Accept that was waiting has returned now
	l.mu.Lock()
	if l.next != windows.InvalidHandle {
		windows.CloseHandle(l.next)
		l.next = windows.InvalidHandle
	}
	l.mu.Unlock()
	l.accept.Unlock()
	return nil
}

// Conn is one end of a pipe connection.
type Conn struct {
	h       windows.Handle
	closing windows.Handle // event, set by Close
	rd, wr  pipeOp

	mu     sync.Mutex
	closed bool
	active sync.WaitGroup // reads and writes in progress
}

// pipeOp is the state of the read or of the write of a connection, of
// which there is one at a time. The OVERLAPPED is here and not on the
// stack because Windows writes to it while the goroutine waits.
type pipeOp struct {
	mu sync.Mutex
	o  windows.Overlapped
}

func newConn(h windows.Handle) (*Conn, error) {
	c := &Conn{h: h}
	var err error
	for _, event := range []*windows.Handle{&c.closing, &c.rd.o.HEvent, &c.wr.o.HEvent} {
		if *event, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

// DialPipe connects to a pipe as a client.
func DialPipe(name string) (*Conn, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	// Identification: the server may see who connects, but not act as
	// that user.
	const sqos = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|sqos, 0)
		if err == nil {
			return newConn(h)
		}
		// Busy: every instance has a client, the server makes a new one.
		if err != windows.ERROR_PIPE_BUSY || time.Now().After(deadline) {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.do(&c.rd, func(o *windows.Overlapped, n *uint32) error { return windows.ReadFile(c.h, b, n, o) })
	switch err {
	case windows.ERROR_BROKEN_PIPE, windows.ERROR_PIPE_NOT_CONNECTED, windows.ERROR_NO_DATA:
		return n, io.EOF // the other end closed
	case nil:
		if n == 0 && len(b) > 0 {
			return 0, io.EOF
		}
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		n, err := c.do(&c.wr, func(o *windows.Overlapped, n *uint32) error { return windows.WriteFile(c.h, b[done:], n, o) })
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

// do runs one read or write and waits for it, or for Close.
func (c *Conn) do(op *pipeOp, start func(*windows.Overlapped, *uint32) error) (int, error) {
	op.mu.Lock()
	defer op.mu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.active.Add(1)
	c.mu.Unlock()
	defer c.active.Done()

	var n uint32
	err := start(&op.o, &n)
	if err == windows.ERROR_IO_PENDING {
		if which, _ := windows.WaitForMultipleObjects([]windows.Handle{op.o.HEvent, c.closing}, false, windows.INFINITE); which != windows.WAIT_OBJECT_0 {
			windows.CancelIoEx(c.h, &op.o)
		}
		err = nil
	}
	if err == nil {
		// Also when it was done at once: this is where the number of
		// bytes of an overlapped operation comes from.
		if err = windows.GetOverlappedResult(c.h, &op.o, &n, true); err == windows.ERROR_OPERATION_ABORTED {
			err = net.ErrClosed
		}
	}
	return int(n), err
}

// Close ends the connection. A Read or Write that is waiting returns
// net.ErrClosed.
func (c *Conn) Close() error {
	c.mu.Lock()
	already := c.closed
	c.closed = true
	c.mu.Unlock()
	if already {
		return nil
	}
	if c.closing != 0 {
		windows.SetEvent(c.closing)
	}
	c.active.Wait()
	err := windows.CloseHandle(c.h)
	for _, event := range []windows.Handle{c.closing, c.rd.o.HEvent, c.wr.o.HEvent} {
		if event != 0 {
			windows.CloseHandle(event)
		}
	}
	return err
}

// Client returns the program at the other end, seen from the server, or "".
func (c *Conn) Client() string {
	var pid uint32
	if windows.GetNamedPipeClientProcessId(c.h, &pid) != nil {
		return ""
	}
	return processName(pid)
}

// processName returns the path of the executable of a process, or "".
func processName(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// Serve answers the clients of the listener until it is closed.
func Serve(l *Listener, kr *sshagent.Keyring) {
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond) // no busy loop when it keeps failing
			continue
		}
		go func() {
			defer conn.Close()
			kr.Serve(conn, conn.Client())
		}()
	}
}

// Relay copies between the pipe and a pair of streams until one of them
// ends. With standard input and output it is the bridge to WSL, where
// socat runs this program for every connection to a Unix socket.
func Relay(name string, in io.Reader, out io.Writer) error {
	conn, err := DialPipe(name)
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, in)
		done <- err
	}()
	go func() {
		_, err := io.Copy(out, conn)
		done <- err
	}()
	return <-done
}
