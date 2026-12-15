// Package diag lets bugs4win record what a program of the 4win series does
// while the user shows a problem.
//
// This package is the same in every program of the series. Change it in all
// of them.
//
// Nothing is recorded, kept or written before the user starts a recording in
// bugs4win. Then bugs4win sets the event of the program, the program connects
// to the pipe of bugs4win and sends what happens, one JSON object per line.
// The recording ends when the pipe does, so it cannot stay on by accident.
// The program writes nothing to the disk.
//
// A recording has everything: the records of log/slog of every level, clicks,
// commands, what is typed, messages, pictures of the windows of the program,
// the stacks when it hangs or crashes. The one thing that it never has is
// what is in a password box, see ui_windows.go.
package diag

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/trace"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxStacks = 8 << 20   // bytes of stack traces at once
	maxQueue  = 256 << 20 // bytes that wait for bugs4win; it hangs when it gets there
	off       = slog.Level(100)

	// CrashHello is the first line of the second connection, which gets what
	// Go writes at a fatal error.
	CrashHello = "crash"
)

// What bugs4win says to the program, a line each.
const (
	SayMark = "mark" // the user pressed "It happened now"
	SayStop = "stop" // send the last things and close the pipe
)

// current is the session of this process, nil before Start.
var current atomic.Pointer[session]

type session struct {
	app, version string
	started      time.Time
	trust        func(path string) error
	level        slog.LevelVar
	out          queue
	log          *slog.Logger // only to bugs4win
	also         *slog.Logger // the log of the program itself, or nil
	ui           uiHook
}

// Start makes the program listen to bugs4win. Call it on the thread of the
// window. Trust checks the executable of who calls itself bugs4win; it is not
// asked in a development build, and may be nil.
//
// It sets the default of log/slog, whose records also go to the handlers in
// also: the log that the program keeps itself. That cannot be the first
// default of log/slog, which would come back here.
func Start(app, version string, trust func(path string) error, also ...slog.Handler) {
	if current.Load() != nil {
		return
	}
	s := newSession(app, version, also...)
	if version != "dev" {
		s.trust = trust
	}
	current.Store(s)
	s.waitForCalls()
}

func newSession(app, version string, also ...slog.Handler) *session {
	s := &session{app: app, version: version, started: time.Now()}
	s.level.Set(off)
	h := slog.NewJSONHandler(&s.out, &slog.HandlerOptions{AddSource: true, Level: &s.level})
	s.log = slog.New(h)
	if len(also) > 0 {
		s.also = slog.New(slog.NewMultiHandler(also...))
	}
	slog.SetDefault(slog.New(slog.NewMultiHandler(append([]slog.Handler{h}, also...)...)))
	s.ui.init(s)
	return s
}

func (s *session) recording() bool { return s.level.Level() != off }

// record sends what happens to bugs4win until one of both ends it.
func (s *session) record(c io.ReadWriteCloser, crash *os.File) {
	s.out.open()
	s.level.Set(slog.LevelDebug)
	s.log.Info("recording", "app", s.app, "version", s.version, "commit", commit(), "started", s.started,
		"go", runtime.Version(), "arch", runtime.GOARCH, "pid", os.Getpid())
	if crash != nil {
		debug.SetTraceback("all")
		debug.SetCrashOutput(crash, debug.CrashOptions{})
		crash.Close() // SetCrashOutput has its own handle
	}
	flight := trace.NewFlightRecorder(trace.FlightRecorderConfig{MinAge: time.Minute, MaxBytes: 64 << 20})
	if flight.Start() != nil {
		flight = nil
	}
	s.ui.install()

	stop := make(chan struct{}) // bugs4win asked, or is gone
	go func() {
		defer close(stop)
		in := bufio.NewScanner(c)
		for in.Scan() {
			switch in.Text() {
			case SayMark:
				s.log.Info("mark")
				s.stacks("mark")
				s.ui.picture()
			case SayStop:
				return
			}
		}
	}()
	cleaned := make(chan struct{})
	go func() {
		defer close(cleaned)
		<-stop
		s.ui.remove()
		s.stacks("end")
		if flight != nil {
			var b bytes.Buffer
			flight.WriteTo(&b)
			flight.Stop()
			s.log.Info("trace", "data", base64.StdEncoding.EncodeToString(b.Bytes()))
		}
		s.log.Info("end")
		s.level.Set(off)
		s.out.close()
	}()
	s.out.sendTo(c) // returns after close, or when bugs4win is gone
	c.Close()
	<-cleaned
	debug.SetCrashOutput(nil, debug.CrashOptions{})
}

func (s *session) stacks(why string) {
	s.log.Info("stacks", "why", why, "text", string(stacks()))
}

// Crash sends a panic that was recovered, when it is being recorded. The log
// of the program itself always gets it. Call it first in the recover handler
// of main, with debug.Stack().
func Crash(recovered any, stack []byte) {
	s := current.Load()
	log := slog.Default()
	if s != nil && !s.recording() {
		if log = s.also; log == nil {
			return
		}
	}
	log.Error("crash", "panic", fmt.Sprint(recovered), "stack", string(stack))
	if s != nil && s.recording() {
		s.stacks("crash")
		s.out.flush(3 * time.Second)
	}
}

// Exit ends the program like os.Exit, and sends what is left to send.
func Exit(code int) {
	if s := current.Load(); s != nil {
		slog.Info("exit", "code", code)
		if s.recording() {
			s.out.flush(3 * time.Second)
		}
	}
	os.Exit(code)
}

// File logs an action on a file, such as "open". Call what it returns with
// the result when the action is done:
//
//	logged := diag.File("open", path)
//	data, err := os.ReadFile(path)
//	logged(err)
func File(action, path string) func(err error) {
	begin := time.Now()
	return func(err error) {
		ms := time.Since(begin).Milliseconds()
		if err != nil {
			logAt(slog.LevelError, action+" failed", "path", path, "ms", ms, "err", err)
			return
		}
		if !slog.Default().Enabled(context.Background(), slog.LevelInfo) {
			return
		}
		size := int64(-1)
		if i, err := os.Stat(path); err == nil {
			size = i.Size()
		}
		logAt(slog.LevelInfo, action, "path", path, "ms", ms, "bytes", size)
	}
}

// logAt logs with the place in the program that called the function that File
// returned, and not the place in this file.
func logAt(level slog.Level, msg string, args ...any) {
	h := slog.Default().Handler()
	if !h.Enabled(context.Background(), level) {
		return
	}
	var pc [1]uintptr
	runtime.Callers(3, pc[:])
	r := slog.NewRecord(time.Now(), level, msg, pc[0])
	r.Add(args...)
	h.Handle(context.Background(), r)
}

// stacks returns the stack traces of all goroutines.
func stacks() []byte {
	for size := 64 << 10; ; size *= 2 {
		buf := make([]byte, size)
		if n := runtime.Stack(buf, true); n < size || size >= maxStacks {
			return buf[:n]
		}
	}
}

func commit() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return ""
}

// queue holds what is to be sent, so that the program never waits for
// bugs4win.
type queue struct {
	mu     sync.Mutex
	wake   sync.Cond
	lines  [][]byte
	size   int
	lost   int
	busy   bool // a write is under way
	opened bool
}

func (q *queue) open() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.wake.L = &q.mu
	q.lines, q.size, q.lost, q.opened = nil, 0, 0, true
}

func (q *queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.opened = false
	q.wake.Broadcast()
}

// Write takes a line. A handler of log/slog writes a record with one Write.
func (q *queue) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case !q.opened:
	case q.size+len(p) > maxQueue:
		q.lost++
	default:
		if q.lost > 0 {
			line := fmt.Appendf(nil, `{"time":%q,"level":"ERROR","msg":"lost","events":%d}`+"\n", time.Now().Format(time.RFC3339Nano), q.lost)
			q.lines, q.size, q.lost = append(q.lines, line), q.size+len(line), 0
		}
		q.lines, q.size = append(q.lines, bytes.Clone(p)), q.size+len(p)
		q.wake.Broadcast()
	}
	return len(p), nil
}

// sendTo writes the lines until the queue is closed and empty, or writing
// fails.
func (q *queue) sendTo(w io.Writer) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		for len(q.lines) == 0 {
			if !q.opened {
				return
			}
			q.wake.Wait()
		}
		lines := q.lines
		q.lines, q.size, q.busy = nil, 0, true
		q.mu.Unlock()
		_, err := w.Write(bytes.Join(lines, nil))
		q.mu.Lock()
		q.busy = false
		q.wake.Broadcast()
		if err != nil {
			q.opened, q.lines = false, nil
			return
		}
	}
}

// flush waits until everything is sent, but not longer than d.
func (q *queue) flush(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		q.mu.Lock()
		done := !q.opened || len(q.lines) == 0 && !q.busy
		q.mu.Unlock()
		if done {
			return
		}
	}
}

// keyText joins the names of keys: "Ctrl+Shift+S".
func keyText(ctrl, alt, shift bool, key string) string {
	var b strings.Builder
	for _, m := range []struct {
		on   bool
		name string
	}{{ctrl, "Ctrl+"}, {alt, "Alt+"}, {shift, "Shift+"}} {
		if m.on {
			b.WriteString(m.name)
		}
	}
	return b.String() + key
}
