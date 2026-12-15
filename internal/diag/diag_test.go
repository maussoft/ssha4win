package diag

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRecord(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	var own bytes.Buffer
	s := newSession("test4win", "1.2.3", slog.NewTextHandler(&own, nil))
	slog.Info("before")
	program, bugs4win := net.Pipe()
	done := make(chan struct{})
	go func() { s.record(program, nil); close(done) }()
	in := bufio.NewReader(bugs4win)
	first, err := in.ReadString('\n')
	if err != nil || !strings.Contains(first, `"version":"1.2.3"`) {
		t.Fatalf("first line %q, %v", first, err)
	}
	slog.Debug("a detail")
	File("open", "/no/such/file")(io.EOF)
	go fmt.Fprintf(bugs4win, "%s\n%s\n", SayMark, SayStop)
	rest, _ := io.ReadAll(in)
	<-done
	slog.Error("after")
	got := string(rest)
	for _, want := range []string{"a detail", `"msg":"mark"`, "TestRecord", `"msg":"trace"`, `"msg":"end"`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s", want)
		}
	}
	for l := range strings.Lines(got) {
		if strings.Contains(l, "open failed") && !strings.Contains(l, "diag_test.go") {
			t.Errorf("not the place of the caller: %s", l)
		}
	}
	if !strings.Contains(got, "open failed") || strings.Contains(first+got, "before") || strings.Contains(got, "after") {
		t.Error("recorded outside the recording")
	}
	if o := own.String(); !strings.Contains(o, "before") || !strings.Contains(o, "after") {
		t.Errorf("the log of the program: %s", o)
	}
}

func TestBugs4winGone(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	s := newSession("test4win", "1.2.3")
	program, bugs4win := net.Pipe()
	done := make(chan struct{})
	go func() { s.record(program, nil); close(done) }()
	bufio.NewReader(bugs4win).ReadString('\n')
	bugs4win.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still recording")
	}
	if s.recording() {
		t.Error("still logging")
	}
}

// TestNeverWaits fills the queue while nobody reads.
func TestNeverWaits(t *testing.T) {
	var q queue
	q.open()
	block, _ := net.Pipe()
	go q.sendTo(block)
	begin := time.Now()
	for range 100000 {
		q.Write([]byte("0123456789\n"))
	}
	if d := time.Since(begin); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestCrashNotRecorded(t *testing.T) {
	Crash("nothing", nil) // no recording, and a program that did not call Start
}
