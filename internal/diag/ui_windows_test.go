package diag

import (
	"bufio"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestPasswordBox types in a text box, and in a password box before and
// after the program shows what is in it.
func TestPasswordBox(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	old := slog.Default()
	defer slog.SetDefault(old)
	s := newSession("test4win", "1.2.3")

	create, post := user32.NewProc("CreateWindowExW"), user32.NewProc("PostMessageW")
	peek, dispatch := user32.NewProc("PeekMessageW"), user32.NewProc("DispatchMessageW")
	edit, _ := syscall.UTF16PtrFromString("EDIT")
	const visible = 0x10000000
	box := func(style uintptr) uintptr {
		h, _, err := create.Call(0, uintptr(unsafe.Pointer(edit)), 0, visible|style, 10, 10, 200, 40, 0, 0, 0, 0)
		if h == 0 {
			t.Skip("no window: ", err)
		}
		return h
	}
	plain, password := box(0), box(esPassword)
	pump := func() {
		for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
			var m struct {
				posted
				rest [4]uintptr
			}
			if r, _, _ := peek.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, pmRemove); r != 0 {
				dispatch.Call(uintptr(unsafe.Pointer(&m)))
			}
		}
	}
	typeIn := func(h uintptr, text string) {
		for _, c := range text {
			post.Call(h, wmChar, uintptr(c), 0)
		}
		pump()
	}

	program, bugs4win := net.Pipe()
	go s.record(program, nil)
	var got strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		in := bufio.NewReaderSize(bugs4win, 1<<20)
		for {
			l, err := in.ReadString('\n')
			got.WriteString(l)
			if err != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	pump()
	typeIn(plain, "plaintext")
	typeIn(password, "hunter2")
	user32.NewProc("SendMessageW").Call(password, emSetPasswordChar, 0, 0) // show the password
	typeIn(password, "hunter3")
	typeIn(plain, "more")
	go bugs4win.Write([]byte(SayStop + "\n"))
	for end := false; !end; {
		pump()
		select {
		case <-done:
			end = true
		default:
		}
	}
	l := got.String()
	if !strings.Contains(l, "plaintext") || !strings.Contains(l, `"text":"more"`) || !strings.Contains(l, `"msg":"password box"`) {
		t.Errorf("not recorded: %.3000s", l)
	}
	if strings.Contains(l, "hunter") {
		t.Error("a password was recorded")
	}
}
