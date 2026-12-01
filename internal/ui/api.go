//go:build windows

// Package ui is what the user sees of ssha4win: the icon in the
// notification area with its menu, and the dialogs that the menu opens.
// There is no main window; a hidden one receives the messages.
package ui

import (
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
)

// Win32 functions that windigo does not wrap, or not in the form needed.
var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	ntdll    = windows.NewLazySystemDLL("ntdll.dll")

	procAppendMenuW           = user32.NewProc("AppendMenuW")
	procSystemParametersInfoW = user32.NewProc("SystemParametersInfoW")
	procGetSysColor           = user32.NewProc("GetSysColor")
	procLoadImageW            = user32.NewProc("LoadImageW")
	procDrawIconEx            = user32.NewProc("DrawIconEx")
	procDestroyIcon           = user32.NewProc("DestroyIcon")
	procDrawTextW             = user32.NewProc("DrawTextW")
	procIsWindowEnabled       = user32.NewProc("IsWindowEnabled")
	procGetWindowTextW        = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW  = user32.NewProc("GetWindowTextLengthW")
	procSetWindowTextW        = user32.NewProc("SetWindowTextW")
	procSetCursor             = user32.NewProc("SetCursor")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procRedrawWindow          = user32.NewProc("RedrawWindow")

	procGetTextExtentPoint32W = gdi32.NewProc("GetTextExtentPoint32W")
	procCreateFontIndirectW   = gdi32.NewProc("CreateFontIndirectW")
	procSelectObject          = gdi32.NewProc("SelectObject")
	procDeleteObject          = gdi32.NewProc("DeleteObject")
	procSetTextColor          = gdi32.NewProc("SetTextColor")
	procSetBkColor            = gdi32.NewProc("SetBkColor")
	procSetBkMode             = gdi32.NewProc("SetBkMode")
	procCreateSolidBrush      = gdi32.NewProc("CreateSolidBrush")

	procShellExecuteW = shell32.NewProc("ShellExecuteW")

	procSetWindowTheme   = uxtheme.NewProc("SetWindowTheme")
	procDwmSetWindowAttr = dwmapi.NewProc("DwmSetWindowAttribute")
	procWineGetVersion   = ntdll.NewProc("wine_get_version")

	procWTSRegisterSessionNotification   = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotification = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
)

func isWine() bool { return procWineGetVersion.Find() == nil }

// logFont is LOGFONTW.
type logFont struct {
	Height, Width, Escapement, Orientation, Weight int32
	Italic, Underline, StrikeOut, CharSet          byte
	OutPrecision, ClipPrecision, Quality, Pitch    byte
	FaceName                                       [32]uint16
}

type size struct{ cx, cy int32 }

const (
	mfString    = 0x0000
	mfGrayed    = 0x0001
	mfChecked   = 0x0008
	mfPopup     = 0x0010
	mfSeparator = 0x0800

	wmSettingChange    = 0x001A
	spiNonClientMetric = 0x0029
	spiGetHighContrast = 0x0042

	idcArrow = 32512
	idcWait  = 32514
	idcHand  = 32649
)

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func boolArg(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func sysColor(index co.COLOR) uint32 {
	c, _, _ := procGetSysColor.Call(uintptr(index))
	return uint32(c)
}

// brushes caches one solid brush per colour; there are only a few.
var brushes = map[uint32]uintptr{}

func solidBrush(c uint32) uintptr {
	b, ok := brushes[c]
	if !ok {
		b, _, _ = procCreateSolidBrush.Call(uintptr(c))
		brushes[c] = b
	}
	return b
}

func appendMenu(h win.HMENU, flags uintptr, id uintptr, text string) {
	var p *uint16
	if text != "" {
		p = utf16Ptr(text)
	}
	procAppendMenuW.Call(uintptr(h), flags, id, uintptr(unsafe.Pointer(p)))
}

func loadCursor(id uintptr) uintptr {
	h, _, _ := procLoadCursorW.Call(0, id)
	return h
}

// waitCursor shows the hourglass until the returned function is called.
func waitCursor() func() {
	old, _, _ := procSetCursor.Call(loadCursor(idcWait))
	return func() { procSetCursor.Call(old) }
}

// shellOpen opens a file or URL with its default application.
func shellOpen(owner win.HWND, target string) {
	procShellExecuteW.Call(uintptr(owner), uintptr(unsafe.Pointer(utf16Ptr("open"))),
		uintptr(unsafe.Pointer(utf16Ptr(target))), 0, 0, 1) // SW_SHOWNORMAL
}

// nonClientMetrics is NONCLIENTMETRICSW.
type nonClientMetrics struct {
	size                                   uint32
	borderWidth, scrollWidth, scrollHeight int32
	captionWidth, captionHeight            int32
	captionFont                            logFont
	smCaptionWidth, smCaptionHeight        int32
	smCaptionFont                          logFont
	menuWidth, menuHeight                  int32
	menuFont, statusFont, messageFont      logFont
	paddedBorderWidth                      int32
}

// messageFont returns the font of message boxes and dialogs.
func messageFont() logFont {
	var ncm nonClientMetrics
	ncm.size = uint32(unsafe.Sizeof(ncm))
	procSystemParametersInfoW.Call(spiNonClientMetric, uintptr(ncm.size), uintptr(unsafe.Pointer(&ncm)), 0)
	return ncm.messageFont
}

func createFont(lf *logFont) uintptr {
	h, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(lf)))
	return h
}

func deleteObject(h uintptr) {
	if h != 0 {
		procDeleteObject.Call(h)
	}
}

func textWidth(hdc uintptr, s string) int32 {
	u, _ := syscall.UTF16FromString(s)
	var sz size
	procGetTextExtentPoint32W.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.cx
}

func setWindowText(h win.HWND, s string) {
	procSetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(s))))
}

// secretText reads the text of a password field as UTF-8 bytes. It does not
// go through a Go string, which could not be wiped afterwards; the caller
// clears the result.
func secretText(h win.HWND) []byte {
	n, _, _ := procGetWindowTextLengthW.Call(uintptr(h))
	buf := make([]uint16, n+1)
	defer clear(buf)
	got, _, _ := procGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), n+1)
	runes := utf16.Decode(buf[:got])
	defer clear(runes)
	out := make([]byte, 0, 3*got) // enough, so that append never moves it
	for _, r := range runes {
		out = utf8.AppendRune(out, r)
	}
	return out
}
