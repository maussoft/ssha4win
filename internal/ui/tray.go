//go:build windows

package ui

import (
	"time"
	"unicode/utf16"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"
)

// tray is the icon in the notification area. It is grey while every key is
// locked, green when a key is unlocked and amber for a moment when a key
// signs, which makes a use that was not expected stand out.
type tray struct {
	hwnd  win.HWND
	icons [3]win.HICON // locked, unlocked, busy
	big   win.HICON    // for the notification

	added bool   // the icon is in the notification area
	busy  bool   // show the amber icon
	last  string // the last use of a key, for the tooltip

	state int // what is shown
	tip   string
}

const (
	trayID   = 1
	tipLimit = 127 // UTF-16 units, without the closing zero
)

func (t *tray) load(h win.HWND) {
	t.hwnd = h
	hInst, _ := h.HInstance()
	load := func(id, size uintptr) win.HICON {
		icon, _, _ := procLoadImageW.Call(uintptr(hInst), id, 1, size, size, 0) // IMAGE_ICON
		return win.HICON(icon)
	}
	small := uintptr(win.GetSystemMetrics(co.SM_CXSMICON))
	for i, id := range []uintptr{iconLocked, iconApp, iconBusy} {
		t.icons[i] = load(id, small)
	}
	t.big = load(iconApp, uintptr(win.GetSystemMetrics(co.SM_CXICON)))
}

func (t *tray) data() winsh.NOTIFYICONDATA {
	var nid winsh.NOTIFYICONDATA
	nid.SetCbSize()
	nid.HWnd = t.hwnd
	nid.UID = trayID
	return nid
}

// show puts the icon in the notification area, or changes it. It returns
// false when the taskbar does not take it, which happens while Windows is
// still starting.
func (t *tray) show(unlocked bool, tip string) bool {
	state := 0
	switch {
	case t.busy:
		state = 2
	case unlocked:
		state = 1
	}
	tip = clip(tip, tipLimit)
	if t.added && state == t.state && tip == t.tip {
		return true
	}
	nid := t.data()
	nid.UFlags = cosh.NIF_MESSAGE | cosh.NIF_ICON | cosh.NIF_TIP | cosh.NIF_SHOWTIP
	nid.UCallbackMessage = wmTray
	nid.HIcon = t.icons[state]
	nid.SetSzTip(tip)
	var err error
	if t.added {
		err = winsh.Shell_NotifyIcon(cosh.NIM_MODIFY, &nid)
	}
	if !t.added || err != nil {
		err = winsh.Shell_NotifyIcon(cosh.NIM_ADD, &nid)
	}
	t.added = err == nil
	t.state, t.tip = state, tip
	return t.added
}

// balloon shows a notification that comes from the icon.
func (t *tray) balloon(title, text string) {
	if !t.added {
		return
	}
	nid := t.data()
	nid.UFlags = cosh.NIF_INFO
	nid.SetSzInfoTitle(title)
	nid.SetSzInfo(text)
	nid.DwInfoFlags = cosh.NIIF_USER | cosh.NIIF_LARGE_ICON
	nid.HBalloonIcon = t.big
	winsh.Shell_NotifyIcon(cosh.NIM_MODIFY, &nid)
}

func (t *tray) remove() {
	if t.added {
		nid := t.data()
		winsh.Shell_NotifyIcon(cosh.NIM_DELETE, &nid)
		t.added = false
	}
	for i, icon := range t.icons {
		if icon != 0 {
			procDestroyIcon.Call(uintptr(icon))
			t.icons[i] = 0
		}
	}
	if t.big != 0 {
		procDestroyIcon.Call(uintptr(t.big))
		t.big = 0
	}
}

// clip shortens a text to what fits in n UTF-16 units.
func clip(s string, n int) string {
	units := utf16.Encode([]rune(s))
	if len(units) <= n {
		return s
	}
	units = units[:n-1]
	if utf16.IsSurrogate(rune(units[len(units)-1])) && units[len(units)-1] < 0xDC00 {
		units = units[:len(units)-1] // half of a pair
	}
	return string(utf16.Decode(units)) + "…"
}

func minutes(n int) time.Duration { return time.Duration(n) * time.Minute }
