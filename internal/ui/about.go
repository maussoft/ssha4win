//go:build windows

package ui

// The About window, laid out like the one of the other programs of the
// series: the logo on the left; on the right the name, the version, a
// one-line description, the author's copyright, the licence and a link to
// the project. No buttons: Esc, Enter or the window's close button close it.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/maussoft/ssha4win/internal/update"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows/registry"
)

func inRect(rc win.RECT, pt win.POINT) bool {
	return pt.X >= rc.Left && pt.X < rc.Right && pt.Y >= rc.Top && pt.Y < rc.Bottom
}

func (a *App) showAbout() {
	wnd := newModal(a.owner(), ui.OptsModal().Title("About "+appName).Size(ui.Dpi(460, 190)), 0)
	x, w := 124, 320
	text := func(t string, y, h int) *ui.Static { return label(wnd, t, x, y, w, h, 0) }
	ver := "Version " + a.version
	if !update.IsRelease(a.version) {
		ver = "Development build (" + a.version + ")"
	}
	title := text(appName, 20, 34)
	text(ver, 58, 20)
	text("An SSH agent for Windows in the notification area.", 86, 20)
	text(fmt.Sprintf("© %d %s (author: Maurits van der Schee)", max(time.Now().Year(), 2026), author), 114, 20)
	text("Released under the MIT License.", 136, 20)

	wnd.On().WmCommandAccelMenu(uint16(co.ID_OK), func() { closeModal(wnd) })     // Enter
	wnd.On().WmCommandAccelMenu(uint16(co.ID_CANCEL), func() { closeModal(wnd) }) // Esc

	msg := messageFont()
	normal := createFont(&msg)
	big := msg
	big.Height = big.Height * 2
	big.Weight = 600
	titleFont := createFont(&big)
	iconSize := ui.DpiX(72)
	hInst, _ := a.wnd.Hwnd().HInstance()
	icon := loadIconScaledDown(uintptr(hInst), iconApp, iconSize)

	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		for _, c := range wnd.Hwnd().EnumChildWindows() {
			c.SendMessage(co.WM_SETFONT, win.WPARAM(normal), 1)
		}
		title.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(titleFont), 1)
		return 0
	})
	// The link is painted by the window itself, in the accent colour.
	var linkRect win.RECT
	wnd.On().WmPaint(func() {
		var ps win.PAINTSTRUCT
		hdcW, err := wnd.Hwnd().BeginPaint(&ps)
		if err != nil {
			return
		}
		defer wnd.Hwnd().EndPaint(&ps)
		hdc := uintptr(hdcW)
		if icon != 0 {
			procDrawIconEx.Call(hdc, uintptr(ui.DpiX(26)), uintptr(ui.DpiY(24)), icon, uintptr(iconSize), uintptr(iconSize), 0, 0, 3) // DI_NORMAL
		}
		old, _, _ := procSelectObject.Call(hdc, normal)
		left, top := int32(ui.DpiX(x)), int32(ui.DpiY(158))
		linkRect = win.RECT{Left: left, Top: top, Right: left + textWidth(hdc, repoURL), Bottom: top + int32(ui.DpiY(20))}
		procSetBkMode.Call(hdc, 1)
		procSetTextColor.Call(hdc, uintptr(colors.accent))
		u, _ := syscall.UTF16FromString(repoURL)
		r := linkRect
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x0020|0x0800) // DT_SINGLELINE|DT_NOPREFIX
		procSelectObject.Call(hdc, old)
	})
	wnd.On().WmSetCursor(func(p ui.WmSetCursor) bool {
		if p.Hwnd() != wnd.Hwnd() || p.Raw.LParam.LoWord() != 1 { // not our client area
			return wnd.Hwnd().DefWindowProc(co.WM_SETCURSOR, p.Raw.WParam, p.Raw.LParam) != 0
		}
		pt, err := win.GetCursorPos()
		if err == nil {
			wnd.Hwnd().ScreenToClientPt(&pt)
		}
		if err == nil && inRect(linkRect, pt) {
			procSetCursor.Call(loadCursor(idcHand))
		} else {
			procSetCursor.Call(loadCursor(idcArrow))
		}
		return true
	})
	wnd.On().WmLButtonUp(func(p ui.WmMouse) {
		if inRect(linkRect, p.Pos()) {
			shellOpen(wnd.Hwnd(), repoURL)
		}
	})
	a.showModal(wnd)

	if icon != 0 {
		procDestroyIcon.Call(icon)
	}
	deleteObject(normal)
	deleteObject(titleFont)
}

// installed reports whether this is the copy the MSI installed, in
// %LOCALAPPDATA%\Programs\ssha4win, and not the portable exe.
func installed() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", appName)
	return strings.EqualFold(filepath.Clean(filepath.Dir(exe)), filepath.Clean(dir))
}

// checkForUpdates runs from the menu of the notification area icon; see
// updatecheck.go.
func (a *App) checkForUpdates() {
	checkUpdates(updateHooks{
		version: a.version,
		owner:   func() ui.Parent { return a.owner() },
		modal:   func(o *ui.VarOptsModal) *ui.Modal { return newModal(a.owner(), o, 0) },
		msgBox:  a.msgBox,
		note:    "The installation locks the keys.",
		quit: func() {
			a.wnd.Hwnd().DestroyWindow()
		},
	})
}

// The start with Windows. The installer writes the command to the Run key
// of the user, so that uninstalling removes it; the setting then decides
// whether a start by Windows stays (see Run). A portable copy has no
// installer and writes the command itself.
const (
	runKey        = `Software\Microsoft\Windows\CurrentVersion\Run`
	autostartFlag = "--autostart"
)

func autostartCommand() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return `"` + exe + `" ` + autostartFlag
}

// autostart reports whether the program starts when the user signs in.
func (a *App) autostart() bool {
	if a.demo || installed() {
		return a.cfg.Autostart
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(appName)
	return err == nil && strings.EqualFold(v, autostartCommand())
}

// setAutostart changes it; the caller saves the settings.
func (a *App) setAutostart(on bool) error {
	if a.demo || installed() {
		a.cfg.Autostart = on
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if on {
		a.cfg.Autostart = true // a start by Windows looks at the setting
		return k.SetStringValue(appName, autostartCommand())
	}
	if err := k.DeleteValue(appName); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}
