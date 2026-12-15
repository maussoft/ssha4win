package diag

import (
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What the user does in the windows of this program is seen by hooks on the
// thread of the window. They see no other program.
//
// What goes into a password box is never looked at. A password box is an edit
// control that hides its text, and one that did so before: a box stays secret
// when the program shows the password. On a picture it is black.

var (
	user32 = windows.NewLazySystemDLL("user32.dll")

	procSetWindowsHookExW   = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx      = user32.NewProc("CallNextHookEx")
	procGetClassNameW       = user32.NewProc("GetClassNameW")
	procInternalGetText     = user32.NewProc("InternalGetWindowText")
	procGetWindowTextW      = user32.NewProc("GetWindowTextW")
	procGetWindowLongW      = user32.NewProc("GetWindowLongW")
	procGetDlgItem          = user32.NewProc("GetDlgItem")
	procGetMenu             = user32.NewProc("GetMenu")
	procGetMenuStringW      = user32.NewProc("GetMenuStringW")
	procGetAncestor         = user32.NewProc("GetAncestor")
	procGetKeyState         = user32.NewProc("GetKeyState")
	procGetKeyNameTextW     = user32.NewProc("GetKeyNameTextW")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procSendMessageTimeoutW = user32.NewProc("SendMessageTimeoutW")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
)

const (
	whGetMessage  = 3
	whCallWndProc = 4
	whCBT         = 5

	hcbtDestroyWnd = 4
	hcbtActivate   = 5
	hcbtSetFocus   = 9

	pmRemove = 1

	wmCommand       = 0x0111
	wmKeyDown       = 0x0100
	wmChar          = 0x0102
	wmSysKeyDown    = 0x0104
	wmNcLButtonDown = 0x00A1
	wmLButtonDown   = 0x0201
	wmLButtonDblClk = 0x0203
	wmRButtonDown   = 0x0204
	wmMButtonDown   = 0x0207
	wmMouseWheel    = 0x020A

	emSetPasswordChar = 0x00CC
	esPassword        = 0x0020
)

// cwp is CWPSTRUCT, and posted the start of MSG.
type cwp struct {
	lParam, wParam uintptr
	message        uint32
	hwnd           uintptr
}

type posted struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
}

// uiHook watches the windows of one thread.
type uiHook struct {
	s      *session
	thread uint32
	hooks  []uintptr
	stop   chan struct{}
	done   chan struct{}
	shoot  chan struct{} // asks for a picture

	mu      sync.Mutex
	secret  map[uintptr]bool // password boxes
	active  uintptr          // the last window that was logged
	typed   []uint16         // text that is being typed
	typedIn uintptr
	began   time.Time
	last    time.Time // the last character
	wheel   time.Time
	input   time.Time // the last thing that the user did
}

// hooked is the hook of this process. A callback of syscall is never freed,
// so there is one of each.
var (
	hooked   *uiHook
	onSent   = sync.OnceValue(func() uintptr { return syscall.NewCallback(sent) })
	onPosted = sync.OnceValue(func() uintptr { return syscall.NewCallback(gotMessage) })
	onCBT    = sync.OnceValue(func() uintptr { return syscall.NewCallback(cbt) })
)

func (u *uiHook) init(s *session) {
	u.s, u.thread = s, windows.GetCurrentThreadId()
	u.shoot = make(chan struct{}, 1)
}

func (u *uiHook) install() {
	u.mu.Lock()
	u.secret, u.typed, u.active = map[uintptr]bool{}, nil, 0
	u.mu.Unlock()
	hooked = u
	for _, w := range u.windows() {
		var title [256]uint16 // without a message, as the window may hang already
		procInternalGetText.Call(w, uintptr(unsafe.Pointer(&title[0])), uintptr(len(title)))
		u.s.log.Info("window", "title", syscall.UTF16ToString(title[:]), "class", className(w), "open", true)
		for _, c := range children(w) {
			u.isSecret(c)
		}
	}
	for _, h := range []struct{ kind, fn uintptr }{{whCallWndProc, onSent()}, {whGetMessage, onPosted()}, {whCBT, onCBT()}} {
		hook, _, err := procSetWindowsHookExW.Call(h.kind, h.fn, 0, uintptr(u.thread))
		if hook == 0 {
			u.s.log.Warn("no hook", "kind", h.kind, "err", err)
			continue
		}
		u.hooks = append(u.hooks, hook)
	}
	u.stop, u.done = make(chan struct{}), make(chan struct{})
	go u.pictures(u.stop)
	go u.watch(u.stop)
	u.picture()
}

func (u *uiHook) remove() {
	for _, h := range u.hooks {
		procUnhookWindowsHookEx.Call(h)
	}
	u.hooks = nil
	close(u.stop)
	<-u.done
	u.flushTyped()
}

func next(code, wParam, lParam uintptr) uintptr {
	r, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
	return r
}

func sent(code, wParam uintptr, m *cwp) uintptr {
	if int32(code) >= 0 {
		switch m.message {
		case wmCommand:
			hooked.command(m.hwnd, m.wParam, m.lParam)
		case emSetPasswordChar:
			if isEdit(m.hwnd) {
				hooked.markSecret(m.hwnd)
			}
		}
	}
	return next(code, wParam, uintptr(unsafe.Pointer(m)))
}

func gotMessage(code, wParam uintptr, m *posted) uintptr {
	if int32(code) >= 0 && wParam == pmRemove {
		hooked.message(m)
	}
	return next(code, wParam, uintptr(unsafe.Pointer(m)))
}

func cbt(code, wParam, lParam uintptr) uintptr {
	u := hooked
	switch int32(code) {
	case hcbtDestroyWnd:
		u.mu.Lock()
		delete(u.secret, wParam)
		if u.active == wParam {
			u.active = 0
		}
		u.mu.Unlock()
	case hcbtSetFocus:
		if wParam != 0 {
			u.isSecret(wParam)
		}
	case hcbtActivate:
		u.mu.Lock()
		again := u.active == wParam
		u.active = wParam
		u.mu.Unlock()
		class, title := className(wParam), windowText(wParam)
		if again || class == "" {
			break
		}
		const messageText = 0xffff // the text of a message box
		if text, _, _ := procGetDlgItem.Call(wParam, messageText); class == "#32770" && text != 0 {
			u.s.log.Info("message", "title", title, "text", windowText(text))
		} else {
			u.s.log.Info("window", "title", title, "class", class)
		}
		u.picture()
	}
	return next(code, wParam, lParam)
}

// did notes that the user did something, which is worth a picture.
func (u *uiHook) did() {
	u.flushTyped()
	u.mu.Lock()
	u.input = time.Now()
	u.mu.Unlock()
	u.picture()
}

func (u *uiHook) message(m *posted) {
	switch m.message {
	case wmCommand:
		u.command(m.hwnd, m.wParam, m.lParam)
	case wmChar:
		u.char(m.hwnd, uint16(m.wParam))
	case wmKeyDown, wmSysKeyDown:
		u.key(m)
	case wmLButtonDown:
		u.click(m, "left")
	case wmLButtonDblClk:
		u.click(m, "double")
	case wmRButtonDown:
		u.click(m, "right")
	case wmMButtonDown:
		u.click(m, "middle")
	case wmNcLButtonDown:
		part := map[uintptr]string{2: "title bar", 3: "system menu", 5: "menu bar", 6: "scroll bar", 7: "scroll bar", 8: "minimize", 9: "maximize", 20: "close"}[m.wParam]
		if part == "" {
			part = "border"
		}
		u.did()
		u.s.log.Info("click", "button", "left", "on", part, "window", windowText(root(m.hwnd)))
	case wmMouseWheel:
		u.mu.Lock()
		again := time.Since(u.wheel) < time.Second
		u.wheel = time.Now()
		u.mu.Unlock()
		if !again {
			u.did()
			u.s.log.Info("wheel", "up", int16(m.wParam>>16) > 0, "window", windowText(root(m.hwnd)))
		}
	}
}

func (u *uiHook) click(m *posted, button string) {
	u.did()
	class := className(m.hwnd)
	args := []any{"button", button, "x", int16(m.lParam), "y", int16(m.lParam >> 16), "on", class, "window", windowText(root(m.hwnd))}
	if strings.EqualFold(class, "Button") || strings.EqualFold(class, "Static") {
		args = append(args, "text", windowText(m.hwnd))
	}
	u.s.log.Info("click", args...)
}

func (u *uiHook) command(hwnd, wParam, lParam uintptr) {
	id, code := wParam&0xffff, wParam>>16&0xffff
	if lParam != 0 { // from a control
		switch class := className(lParam); {
		case code != 0: // not a click
		case strings.EqualFold(class, "Button"):
			args := []any{"id", id, "text", windowText(lParam), "from", "button"}
			const styleIndex, typeMask, bmGetCheck = ^uintptr(15), 0xf, 0x00F0
			style, _, _ := procGetWindowLongW.Call(lParam, styleIndex)
			if t := style & typeMask; t >= 2 && t <= 6 || t == 9 { // check boxes and radio buttons
				on, _, _ := procSendMessageW.Call(lParam, bmGetCheck, 0, 0)
				args = append(args, "checked", on == 1)
			}
			u.s.log.Info("command", args...)
		case strings.EqualFold(class, "ToolbarWindow32"):
			u.s.log.Info("command", "id", id, "from", "toolbar")
		}
		return
	}
	text := ""
	if menu, _, _ := procGetMenu.Call(hwnd); menu != 0 {
		var buf [256]uint16
		procGetMenuStringW.Call(menu, id, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
		text, _, _ = strings.Cut(syscall.UTF16ToString(buf[:]), "\t")
	}
	from := "menu"
	if code == 1 {
		from = "key"
	}
	u.s.log.Info("command", "id", id, "text", text, "from", from)
	u.picture()
}

func (u *uiHook) char(hwnd uintptr, c uint16) {
	if c < 0x20 || c == 0x7f {
		return
	}
	if u.isSecret(hwnd) {
		u.flushTyped() // of the box before
		return
	}
	u.mu.Lock()
	other := u.typedIn != hwnd
	u.mu.Unlock()
	if other {
		u.flushTyped()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.typed) == 0 {
		u.typedIn, u.began = hwnd, time.Now()
	}
	u.typed, u.last = append(u.typed, c), time.Now()
}

// flushTyped logs the text that was typed until now as one record.
func (u *uiHook) flushTyped() {
	u.mu.Lock()
	text, hwnd, began := u.typed, u.typedIn, u.began
	u.typed = nil
	u.mu.Unlock()
	if len(text) > 0 {
		u.s.log.Info("typed", "text", string(utf16.Decode(text)), "on", className(hwnd), "began", began)
		u.picture()
	}
}

// key logs the keys that do something; those that type are in char.
func (u *uiHook) key(m *posted) {
	vk := m.wParam
	if vk >= 0x10 && vk <= 0x12 || vk == 0x14 || vk == 0x5B || vk == 0x5C || vk >= 0xA0 && vk <= 0xA5 {
		return // Shift, Ctrl, Alt, Caps Lock, Windows
	}
	down := func(vk uintptr) bool { r, _, _ := procGetKeyState.Call(vk); return int16(r) < 0 }
	ctrl, alt, shift := down(0x11), down(0x12), down(0x10)
	altGr := ctrl && alt
	types := vk == 0x20 || vk >= 0x30 && vk <= 0x5A || vk >= 0x60 && vk <= 0x6F || vk >= 0xBA && vk <= 0xE2
	if types && (!ctrl && !alt || altGr) {
		return
	}
	if u.isSecret(m.hwnd) && !ctrl && !alt {
		return // not even how long it is
	}
	repeat := m.lParam&(1<<30) != 0
	if repeat {
		u.s.log.Debug("key repeats", "key", keyName(m.lParam))
		return
	}
	u.did()
	u.s.log.Info("key", "key", keyText(ctrl, alt, shift, keyName(m.lParam)), "on", className(m.hwnd), "window", windowText(root(m.hwnd)))
}

func keyName(lParam uintptr) string {
	var buf [64]uint16
	procGetKeyNameTextW.Call(lParam&^(1<<25), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:])
}

func isEdit(hwnd uintptr) bool {
	return strings.Contains(strings.ToLower(className(hwnd)), "edit")
}

func (u *uiHook) markSecret(hwnd uintptr) {
	u.mu.Lock()
	first := !u.secret[hwnd]
	u.secret[hwnd] = true
	u.mu.Unlock()
	if first {
		u.s.log.Info("password box", "window", windowText(root(hwnd)))
	}
}

// isSecret reports whether a window is, or was, a password box.
func (u *uiHook) isSecret(hwnd uintptr) bool {
	u.mu.Lock()
	known := u.secret[hwnd]
	u.mu.Unlock()
	if known {
		return true
	}
	const gwlStyle = ^uintptr(15) // -16
	if style, _, _ := procGetWindowLongW.Call(hwnd, gwlStyle); style&esPassword == 0 || !isEdit(hwnd) {
		return false
	}
	u.markSecret(hwnd)
	return true
}

// watch asks the window every quarter of a second whether it still answers,
// and logs the stacks of the program when it does not.
func (u *uiHook) watch(stop chan struct{}) {
	defer close(u.done)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		u.mu.Lock()
		idle := len(u.typed) > 0 && time.Since(u.last) > time.Second
		u.mu.Unlock()
		if idle {
			u.flushTyped()
		}
		w := u.windows()
		if len(w) == 0 {
			continue
		}
		began := time.Now()
		for hung := false; ; {
			const wmNull = 0
			var r uintptr
			ok, _, _ := procSendMessageTimeoutW.Call(w[0], wmNull, 0, 0, 0, 500, uintptr(unsafe.Pointer(&r)))
			if ok != 0 || !windows.IsWindow(windows.HWND(w[0])) {
				if hung {
					u.s.log.Warn("window answers again", "ms", time.Since(began).Milliseconds(), "began", began)
					u.picture()
				}
				break
			}
			if !hung {
				hung = true
				u.s.log.Warn("window does not answer", "began", began)
				u.s.stacks("hang")
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}
}

// windows returns the visible windows of the thread, the one on top first.
func (u *uiHook) windows() []uintptr {
	var list []uintptr
	enumMu.Lock()
	defer enumMu.Unlock()
	found = nil
	windows.EnumWindows(onWindow(), unsafe.Pointer(nil))
	for _, w := range found {
		var pid uint32
		if t, _ := windows.GetWindowThreadProcessId(windows.HWND(w), &pid); t != u.thread {
			continue
		}
		if v, _, _ := procIsWindowVisible.Call(w); v != 0 {
			list = append(list, w)
		}
	}
	return list
}

func children(parent uintptr) []uintptr {
	enumMu.Lock()
	defer enumMu.Unlock()
	found = nil
	windows.EnumChildWindows(windows.HWND(parent), onWindow(), unsafe.Pointer(nil))
	return found
}

var (
	enumMu   sync.Mutex
	found    []uintptr
	onWindow = sync.OnceValue(func() uintptr {
		return syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
			found = append(found, hwnd)
			return 1
		})
	})
)

func root(hwnd uintptr) uintptr {
	r, _, _ := procGetAncestor.Call(hwnd, 2) // GA_ROOT
	return r
}

func className(hwnd uintptr) string {
	var buf [128]uint16
	procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	name := syscall.UTF16ToString(buf[:])
	if strings.HasPrefix(name, "WNDCLASS") { // a name that windigo made up
		return "window"
	}
	return name
}

func windowText(hwnd uintptr) string {
	var buf [2048]uint16
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:])
}
