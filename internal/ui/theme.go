//go:build windows

package ui

// Light and dark mode, as in the other programs of the series. The dialogs
// and the menu follow the "app mode" of Windows (Settings > Personalization
// > Colors), also when it changes while the program runs. Popup menus only
// turn dark through undocumented uxtheme functions, which exist on Windows
// 10 1809 and later.
//
// SSHA4WIN_THEME=dark (or light) overrides the system setting, which helps
// to try the dark look under Wine.

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// palette holds the colours of one mode (COLORREF, 0x00BBGGRR).
type palette struct {
	text   uint32
	dialog uint32 // dialog background
	field  uint32 // edit boxes
	accent uint32 // links
}

var (
	lightPalette = palette{accent: 0x00C06700} // #0067C0
	darkPalette  = palette{
		text:   0x00FFFFFF,
		dialog: 0x00202020,
		field:  0x002D2D2D,
		accent: 0x00FFCD60, // #60CDFF
	}
	darkMode bool
	colors   palette
)

// Undocumented uxtheme exports, by ordinal (0 when missing).
var (
	uxAllowDarkModeForWindow uintptr // 133
	uxSetPreferredAppMode    uintptr // 135 (AllowDarkModeForApp on 1809)
	uxFlushMenuThemes        uintptr // 136
	uxRefreshImmersivePolicy uintptr // 104
)

func initTheme() {
	if !isWine() { // Wine has no such exports, and might have others there
		if _, _, build := windows.RtlGetNtVersionNumbers(); build&0xffff >= 17763 {
			if h, err := windows.LoadLibraryEx("uxtheme.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err == nil {
				get := func(ord uintptr) uintptr {
					p, _ := windows.GetProcAddressByOrdinal(h, ord)
					return p
				}
				uxAllowDarkModeForWindow = get(133)
				uxSetPreferredAppMode = get(135)
				uxFlushMenuThemes = get(136)
				uxRefreshImmersivePolicy = get(104)
				if uxSetPreferredAppMode != 0 {
					syscall.SyscallN(uxSetPreferredAppMode, 1) // AllowDark: follow the system
				}
			}
		}
	}
	darkMode = !systemDark() // so that loadTheme sees a change
	loadTheme()
}

// systemDark reports whether Windows apps should be dark. With a High
// Contrast theme the app stays light, which uses the system colours.
func systemDark() bool {
	switch os.Getenv("SSHA4WIN_THEME") {
	case "dark":
		return true
	case "light":
		return false
	}
	if highContrast() {
		return false
	}
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err == nil && v == 0
}

func highContrast() bool {
	type highContrast struct {
		size, flags uint32
		scheme      uintptr
	}
	hc := highContrast{size: uint32(unsafe.Sizeof(highContrast{}))}
	r, _, _ := procSystemParametersInfoW.Call(spiGetHighContrast, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0)
	return r != 0 && hc.flags&1 != 0
}

// loadTheme reads the system mode into darkMode and colors; it reports
// whether the mode changed.
func loadTheme() bool {
	if uxRefreshImmersivePolicy != 0 {
		syscall.SyscallN(uxRefreshImmersivePolicy)
	}
	dark := systemDark()
	changed := dark != darkMode
	darkMode = dark
	if dark {
		colors = darkPalette
	} else {
		colors = lightPalette
		colors.text = sysColor(co.COLOR_WINDOWTEXT)
		colors.dialog = sysColor(co.COLOR_BTNFACE)
		colors.field = sysColor(co.COLOR_WINDOW)
	}
	if changed && uxFlushMenuThemes != 0 {
		syscall.SyscallN(uxFlushMenuThemes)
	}
	return changed
}

func setTheme(h win.HWND, name string) {
	var p *uint16
	if name != "" {
		p = utf16Ptr(name)
	}
	procSetWindowTheme.Call(uintptr(h), uintptr(unsafe.Pointer(p)), 0)
}

// allowDark lets a window use the dark variants of its theme (and of its
// menus), where Windows has the export for it.
func allowDark(h win.HWND) {
	if uxAllowDarkModeForWindow != 0 {
		syscall.SyscallN(uxAllowDarkModeForWindow, uintptr(h), boolArg(darkMode))
	}
}

// themeFrame makes a window's title bar dark or light.
func themeFrame(h win.HWND) {
	v := uint32(boolArg(darkMode))
	allowDark(h)
	if r, _, _ := procDwmSetWindowAttr.Call(uintptr(h), 20, uintptr(unsafe.Pointer(&v)), 4); r != 0 { // DWMWA_USE_IMMERSIVE_DARK_MODE
		procDwmSetWindowAttr.Call(uintptr(h), 19, uintptr(unsafe.Pointer(&v)), 4) // before Windows 10 20H1
	}
}

// themeControl gives a control in a dialog the look of the current mode.
func themeControl(h win.HWND) {
	cls, _ := h.GetClassName()
	name := ""
	switch cls {
	case "Button", "ScrollBar":
		name = "DarkMode_Explorer"
	case "Edit", "ComboBox":
		name = "DarkMode_CFD"
	default:
		return
	}
	if !darkMode {
		name = "Explorer"
	}
	allowDark(h)
	setTheme(h, name)
	h.SendMessage(co.WM_THEMECHANGED, 0, 0)
}

// themeDialog themes a window and its controls.
func themeDialog(h win.HWND) {
	themeFrame(h)
	if darkMode || uxAllowDarkModeForWindow != 0 {
		for _, c := range h.EnumChildWindows() {
			themeControl(c)
		}
	}
	procRedrawWindow.Call(uintptr(h), 0, 0, 0x0001|0x0004|0x0080|0x0400) // RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN|RDW_FRAME
}

// newModal is ui.NewModal in the current mode: dialog background, label
// and edit colours, and the dark control themes. The owner of the dialogs
// is hidden, so each one gets a button on the taskbar to be found by.
func newModal(parent ui.Parent, opts *ui.VarOptsModal, exStyle co.WS_EX) *ui.Modal {
	pal := colors
	opts.ClassBrush(win.HBRUSH(solidBrush(pal.dialog))).ClassIconId(iconApp).
		ExStyle(co.WS_EX_DLGMODALFRAME | co.WS_EX_APPWINDOW | exStyle)
	wnd := ui.NewModal(parent, opts)
	on := wnd.On()
	on.WmCtlColorStatic(func(p ui.WmCtlColor) win.HBRUSH {
		procSetTextColor.Call(uintptr(p.Hdc()), uintptr(pal.text))
		procSetBkColor.Call(uintptr(p.Hdc()), uintptr(pal.dialog))
		return win.HBRUSH(solidBrush(pal.dialog))
	})
	if darkMode {
		on.WmCtlColorEdit(func(p ui.WmCtlColor) win.HBRUSH {
			procSetTextColor.Call(uintptr(p.Hdc()), uintptr(pal.text))
			procSetBkColor.Call(uintptr(p.Hdc()), uintptr(pal.field))
			return win.HBRUSH(solidBrush(pal.field))
		})
		on.WmCtlColorBtn(func(p ui.WmCtlColor) win.HBRUSH {
			procSetBkColor.Call(uintptr(p.Hdc()), uintptr(pal.dialog))
			return win.HBRUSH(solidBrush(pal.dialog))
		})
	}
	on.Wm(co.WM_SHOWWINDOW, func(p ui.Wm) uintptr {
		if p.WParam != 0 {
			themeDialog(wnd.Hwnd())
		}
		return wnd.Hwnd().DefWindowProc(p.Msg, p.WParam, p.LParam)
	})
	return wnd
}
