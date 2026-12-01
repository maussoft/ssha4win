//go:build windows

package endpoint

// PuTTY, WinSCP and other programs that use Pageant find it by its window.
// They put one request of the ssh-agent protocol in a file mapping and send
// the window a WM_COPYDATA with the name of the mapping; Pageant writes the
// reply in the same mapping. A hidden window with the class and the title
// of Pageant therefore makes this agent their Pageant.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pageantName   = "Pageant"  // window class and title
	pageantCopyID = 0x804e50ba // AGENT_COPYDATA_ID
	wmCopyData    = 0x004A
	fileMapAll    = 0x000F001F // FILE_MAP_ALL_ACCESS
	wsPopup       = 0x80000000
)

// ErrPageantRunning tells that PuTTY's Pageant, or a program that acts as
// it, is running: two of them would take each other's requests.
var ErrPageantRunning = errors.New("Pageant is already running")

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW         = user32.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32.NewProc("CreateWindowExW")
	procDestroyWindow            = user32.NewProc("DestroyWindow")
	procDefWindowProcW           = user32.NewProc("DefWindowProcW")
	procFindWindowW              = user32.NewProc("FindWindowW")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	procOpenFileMappingA         = kernel32.NewProc("OpenFileMappingA")

	pageantProc       = syscall.NewCallback(pageantWndProc)
	pageantRegistered bool
	// pageantHandler answers a request; it is set while the window exists.
	pageantHandler func(request []byte, client string) []byte
)

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   uintptr
	icon       uintptr
	cursor     uintptr
	background uintptr
	menuName   *uint16
	className  *uint16
	iconSm     uintptr
}

type copyDataStruct struct {
	dwData uintptr
	cbData uint32
	lpData uintptr
}

// Pageant is the window that answers as Pageant.
type Pageant struct{ hwnd uintptr }

// PageantRunning reports whether there is a Pageant window, of any program.
func PageantRunning() bool {
	name, _ := syscall.UTF16PtrFromString(pageantName)
	h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)))
	return h != 0
}

// StartPageant creates the window. It has to be called on a thread with a
// message loop, and handle is called on that thread: with a request of the
// agent protocol and the program that sent it, for the reply.
func StartPageant(handle func(request []byte, client string) []byte) (*Pageant, error) {
	if PageantRunning() {
		return nil, ErrPageantRunning
	}
	inst, _, _ := procGetModuleHandleW.Call(0)
	name, _ := syscall.UTF16PtrFromString(pageantName)
	if !pageantRegistered {
		wc := wndClassEx{wndProc: pageantProc, instance: inst, className: name}
		wc.size = uint32(unsafe.Sizeof(wc))
		if atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
			return nil, fmt.Errorf("Pageant window class: %w", err)
		}
		pageantRegistered = true
	}
	// A top-level window that is never shown. Not a message-only window:
	// FindWindow, with which the clients look for Pageant, skips those.
	hwnd, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)),
		wsPopup, 0, 0, 0, 0, 0, 0, inst, 0)
	if hwnd == 0 {
		return nil, fmt.Errorf("Pageant window: %w", err)
	}
	pageantHandler = handle
	return &Pageant{hwnd: hwnd}, nil
}

// Close destroys the window, on the thread that created it.
func (p *Pageant) Close() {
	pageantHandler = nil
	procDestroyWindow.Call(p.hwnd)
}

func pageantWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	if msg == wmCopyData {
		if answerCopyData(wParam, lParam) {
			return 1
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

// osPointer makes a pointer of an address in memory that is not Go's.
func osPointer(addr uintptr) unsafe.Pointer { return unsafe.Add(unsafe.Pointer(nil), addr) }

// answerCopyData handles one request. False tells the client that it was
// not answered.
func answerCopyData(sender, lParam uintptr) bool {
	handle := pageantHandler
	if handle == nil || lParam == 0 {
		return false
	}
	cds := (*copyDataStruct)(osPointer(lParam))
	if cds.dwData != pageantCopyID || cds.lpData == 0 || cds.cbData == 0 || cds.cbData > 1024 {
		return false
	}
	// The name of the mapping, in ANSI and ended by a zero.
	name := bytes.Clone(unsafe.Slice((*byte)(osPointer(cds.lpData)), cds.cbData))
	if i := bytes.IndexByte(name, 0); i <= 0 {
		return false
	}
	h, _, _ := procOpenFileMappingA.Call(fileMapAll, 0, uintptr(unsafe.Pointer(&name[0])))
	if h == 0 {
		return false
	}
	mapping := windows.Handle(h)
	defer windows.CloseHandle(mapping)
	if !ownedByUser(mapping) {
		return false
	}
	addr, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return false
	}
	defer windows.UnmapViewOfFile(addr)
	// The size of the mapping is the client's choice: 8192 bytes in old
	// versions of PuTTY, more in new ones.
	var mbi windows.MemoryBasicInformation
	if windows.VirtualQuery(addr, &mbi, unsafe.Sizeof(mbi)) != nil || mbi.RegionSize < 5 {
		return false
	}
	view := unsafe.Slice((*byte)(osPointer(addr)), mbi.RegionSize)
	failure := []byte{0, 0, 0, 1, 5} // SSH_AGENT_FAILURE
	reply := failure
	if n := uint64(binary.BigEndian.Uint32(view)); n > 0 && n <= uint64(len(view)-4) {
		reply = handle(bytes.Clone(view[:4+n]), windowProcess(sender))
		if len(reply) > len(view) {
			reply = failure
		}
	}
	copy(view, reply)
	return true
}

// ownedByUser reports whether a file mapping was made by the user who runs
// this program, which is what Pageant checks too: any program on the
// desktop can send a message to the window, also one of another user.
func ownedByUser(mapping windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(mapping, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	if owner == nil {
		// Windows gives every object an owner. Wine does not, and has no
		// other users to keep out either.
		return isWine()
	}
	token := windows.GetCurrentProcessToken()
	if user, err := token.GetTokenUser(); err == nil && windows.EqualSid(owner, user.User.Sid) {
		return true
	}
	// What an elevated program makes belongs to the Administrators group by
	// default. That owner is accepted when it is the default of this
	// program as well, so when it runs elevated itself.
	var n uint32
	windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &n)
	if n == 0 {
		return false
	}
	buf := make([]byte, n)
	if windows.GetTokenInformation(token, windows.TokenOwner, &buf[0], n, &n) != nil {
		return false
	}
	def := (*struct{ Owner *windows.SID })(unsafe.Pointer(&buf[0])).Owner
	return def != nil && windows.EqualSid(owner, def)
}

// isWine reports whether the program runs in Wine, which has an export for
// that in its ntdll.
func isWine() bool {
	return windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil
}

// windowProcess returns the program that owns a window, or "".
func windowProcess(hwnd uintptr) string {
	if hwnd == 0 {
		return ""
	}
	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return ""
	}
	return processName(pid)
}
