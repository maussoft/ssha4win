//go:build windows

package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mevdschee/ssha4win/internal/config"
	"github.com/mevdschee/ssha4win/internal/endpoint"
	"github.com/mevdschee/ssha4win/internal/sshagent"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"
)

// The dialogs have no visible owner. They belong to the hidden window,
// which is moved to the middle of the screen first, because windigo centres
// a dialog on its owner.

// owner returns the window that a new dialog or message belongs to: the
// innermost dialog that is open, or else the hidden window.
func (a *App) owner() ui.Parent {
	if n := len(a.modals); n > 0 {
		return a.modals[n-1]
	}
	// The monitor with the mouse pointer is where the user is looking.
	pt, _ := win.GetCursorPos()
	if mi, err := win.MonitorFromPoint(pt, co.MONITOR_DEFAULTTONEAREST).GetMonitorInfo(); err == nil {
		rc := mi.RcWork
		a.wnd.Hwnd().SetWindowPos(0, win.POINT{X: (rc.Left + rc.Right) / 2, Y: (rc.Top + rc.Bottom) / 2},
			win.SIZE{}, co.SWP_NOSIZE|co.SWP_NOZORDER|co.SWP_NOACTIVATE)
	}
	return a.wnd
}

// showModal shows a dialog of newModal and waits until it is closed.
func (a *App) showModal(wnd *ui.Modal) {
	a.blocked++
	a.modals = append(a.modals, wnd)
	wnd.ShowModal()
	a.modals = a.modals[:len(a.modals)-1]
	a.blocked--
}

// msgBox shows a message box and returns the button that closed it.
func (a *App) msgBox(text string, flags co.MB) co.ID {
	a.blocked++
	defer func() { a.blocked-- }()
	ret, _ := a.owner().Hwnd().MessageBox(text, appName, flags|co.MB_SETFOREGROUND)
	return ret
}

func closeModal(wnd *ui.Modal) { wnd.Hwnd().SendMessage(co.WM_CLOSE, 0, 0) }

func label(parent ui.Parent, text string, x, y, cx, cy int, style co.SS) *ui.Static {
	return ui.NewStatic(parent, ui.OptsStatic().Text(text).Position(ui.Dpi(x, y)).Size(ui.Dpi(cx, cy)).
		CtrlStyle(co.SS_LEFT|co.SS_NOPREFIX|style))
}

func okCancel(wnd *ui.Modal, okText string, x, y int) *ui.Button {
	ok := ui.NewButton(wnd, ui.OptsButton().Text(okText).Position(ui.Dpi(x, y)).
		CtrlId(uint16(co.ID_OK)).CtrlStyle(co.BS_DEFPUSHBUTTON))
	cancel := ui.NewButton(wnd, ui.OptsButton().Text("Cancel").Position(ui.Dpi(x+96, y)).
		CtrlId(uint16(co.ID_CANCEL)))
	cancel.On().BnClicked(func() { closeModal(wnd) })
	return ok
}

// boldFont makes the font of the headings in a dialog: the message font,
// semibold. The caller deletes it when the dialog has closed.
func boldFont(headings ...*ui.Static) uintptr {
	lf := messageFont()
	lf.Weight = 600
	font := createFont(&lf)
	if font != 0 {
		for _, h := range headings {
			h.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(font), 1)
		}
	}
	return font
}

// checkBox makes a check box with a label. In dark mode the label is a
// separate text (a themed check box draws its text black, also in dark
// mode); clicking it toggles the box.
func checkBox(parent ui.Parent, text string, x, y, cx int, checked bool) *ui.CheckBox {
	state := co.BST_UNCHECKED
	if checked {
		state = co.BST_CHECKED
	}
	if !darkMode {
		return ui.NewCheckBox(parent, ui.OptsCheckBox().Text(text).Position(ui.Dpi(x, y+2)).Size(ui.Dpi(cx, 20)).State(state))
	}
	box := ui.NewCheckBox(parent, ui.OptsCheckBox().Position(ui.Dpi(x, y+2)).Size(ui.Dpi(18, 20)).State(state))
	lbl := ui.NewStatic(parent, ui.OptsStatic().Text(text).Position(ui.Dpi(x+19, y+4)).Size(ui.Dpi(cx-19, 18)).
		CtrlStyle(co.SS_LEFT|co.SS_NOTIFY))
	lbl.On().StnClicked(func() {
		if r, _, _ := procIsWindowEnabled.Call(uintptr(box.Hwnd())); r != 0 {
			box.SetCheckAndTrigger(!box.IsChecked())
		}
	})
	return box
}

// askPassphrase asks for the passphrase of a key until try accepts one. It
// returns false when the user gives up. More is the number of other keys
// that the passphrase is tried on as well, which the dialog mentions.
func (a *App) askPassphrase(k sshagent.KeyInfo, more int, try func(passphrase []byte) error) bool {
	wnd := newModal(a.owner(), ui.OptsModal().Title("Unlock "+k.Name).Size(ui.Dpi(420, 172)), 0)
	label(wnd, "Enter the passphrase of this key:", 14, 12, 392, 20, 0)
	label(wnd, k.Path, 14, 34, 392, 20, co.SS_PATHELLIPSIS)
	edit := ui.NewEdit(wnd, ui.OptsEdit().Position(ui.Dpi(14, 62)).Width(ui.DpiX(392)).
		CtrlStyle(co.ES_AUTOHSCROLL|co.ES_PASSWORD))
	hint := ""
	switch {
	case more == 1:
		hint = "It is tried on the other locked key as well."
	case more > 1:
		hint = fmt.Sprintf("It is tried on the %d other locked keys as well.", more)
	}
	note := label(wnd, hint, 14, 94, 392, 20, 0)
	ok := okCancel(wnd, "Unlock", 214, 132)

	unlocked := false
	ok.On().BnClicked(func() {
		passphrase := secretText(edit.Hwnd())
		setWindowText(edit.Hwnd(), "")
		restore := waitCursor() // deriving the key from the passphrase takes a moment
		err := try(passphrase)
		restore()
		clear(passphrase)
		switch {
		case err == nil:
			unlocked = true
			closeModal(wnd)
		case errors.Is(err, sshagent.ErrPassphrase):
			setWindowText(note.Hwnd(), "Wrong passphrase. Try again.")
			edit.Focus()
		default:
			a.msgBox("Cannot unlock "+k.Name+".\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
			closeModal(wnd)
		}
	})
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		wnd.UiThread(func() { edit.Focus() })
		return 0
	})
	a.showModal(wnd)
	return unlocked
}

// confirmation is a sign request that waits for the user's answer.
type confirmation struct {
	req    sshagent.Request
	answer chan bool
}

// confirm asks the user to allow a signature. The agent calls it on the
// goroutine of the client connection, which waits for the answer; a request
// that came through the Pageant window is already on the window's thread.
func (a *App) confirm(r sshagent.Request) bool {
	if win.GetCurrentThreadId() == a.thread {
		return a.askConfirm(r)
	}
	c := &confirmation{req: r, answer: make(chan bool, 1)}
	a.post(func() {
		if a.hwnd.Load() == 0 { // the program is ending
			c.answer <- false
			return
		}
		a.confirms = append(a.confirms, c)
		a.nextConfirm()
	})
	return <-c.answer
}

// nextConfirm asks the questions that wait, one after another.
func (a *App) nextConfirm() {
	if a.confirming || len(a.confirms) == 0 {
		return // the loop below goes on with what was added
	}
	if a.menuOpen {
		win.EndMenu() // showMenu comes back here when the menu is gone
		return
	}
	a.confirming = true
	for len(a.confirms) > 0 {
		c := a.confirms[0]
		a.confirms = a.confirms[1:]
		c.answer <- a.askConfirm(c.req)
	}
	a.confirming = false
}

// askConfirm shows a sign request. The dialog stays above other windows,
// because the program that waits for it is another one. Deny is the
// default button and Enter only allows when Allow has the focus, so that
// typing in another window when the dialog appears does not allow by
// accident.
func (a *App) askConfirm(r sshagent.Request) bool {
	rows := [][2]string{{"Key", r.Key.String()}, {"For", r.What()}}
	if r.Client != "" {
		rows = append(rows, [2]string{"Program", r.Client})
	}
	if r.Forwarded != "" {
		rows = append(rows, [2]string{"Through", "agent forwarding to " + r.Forwarded})
	}
	height := 50 + 24*len(rows) + 56
	wnd := newModal(a.owner(), ui.OptsModal().Title(appName).Size(ui.Dpi(500, height)), co.WS_EX_TOPMOST)
	title := label(wnd, "Allow the use of this key?", 14, 14, 472, 20, 0)
	for i, row := range rows {
		y := 46 + 24*i
		label(wnd, row[0], 14, y, 70, 20, 0)
		label(wnd, row[1], 88, y, 398, 20, co.SS_PATHELLIPSIS)
	}
	const idAllow = 1001
	y := height - 40
	allow := ui.NewButton(wnd, ui.OptsButton().Text("&Allow").Position(ui.Dpi(294, y)).CtrlId(idAllow))
	deny := ui.NewButton(wnd, ui.OptsButton().Text("&Deny").Position(ui.Dpi(390, y)).
		CtrlId(uint16(co.ID_CANCEL)).CtrlStyle(co.BS_DEFPUSHBUTTON))
	allowed := false
	allow.On().BnClicked(func() {
		allowed = true
		closeModal(wnd)
	})
	deny.On().BnClicked(func() { closeModal(wnd) })
	wnd.On().WmCommandAccelMenu(uint16(co.ID_OK), func() { // Enter
		allowed = win.GetFocus() == allow.Hwnd()
		closeModal(wnd)
	})
	var bold uintptr
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		bold = boldFont(title)
		wnd.UiThread(func() { deny.Focus() })
		return 0
	})
	a.showModal(wnd)
	deleteObject(bold)
	return allowed
}

// showSettings is the Settings dialog.
func (a *App) showSettings() {
	cfg := a.cfg
	wnd := newModal(a.owner(), ui.OptsModal().Title(appName+" settings").Size(ui.Dpi(460, 352)), 0)
	const x, w = 26, 420

	// A check box, a number and "minutes ...".
	timeRow := func(text, unit string, y, value, preset int) (*ui.CheckBox, *ui.Edit) {
		box := checkBox(wnd, text, x, y, 196, value > 0)
		if value == 0 {
			value = preset
		}
		edit := ui.NewEdit(wnd, ui.OptsEdit().Text(strconv.Itoa(value)).Position(ui.Dpi(x+200, y)).
			Width(ui.DpiX(52)).CtrlStyle(co.ES_AUTOHSCROLL|co.ES_NUMBER|co.ES_RIGHT))
		label(wnd, unit, x+260, y+3, 160, 20, 0)
		return box, edit
	}

	lockHead := label(wnd, "Lock the keys", 14, 14, w, 20, 0)
	idleBox, idleEdit := timeRow("When a key was not &used for", "minutes", 42, cfg.IdleMinutes, 15)
	lifeBox, lifeEdit := timeRow("When a key was un&locked for", "minutes", 70, cfg.LifetimeMinutes, 480)
	withWindows := checkBox(wnd, "When &Windows is locked, goes to sleep or you sign out", x, 98, w, cfg.LockWithWindows)

	useHead := label(wnd, "Use of the keys", 14, 136, w, 20, 0)
	confirm := checkBox(wnd, "&Ask before every use of a key", x, 164, w, cfg.Confirm)
	pageant := checkBox(wnd, "Answer &PuTTY and WinSCP, as Pageant does", x, 192, w, cfg.Pageant)

	startHead := label(wnd, "Start", 14, 230, w, 20, 0)
	autostart := checkBox(wnd, "&Start "+appName+" when I sign in to Windows", x, 258, w, a.autostart())

	ok := okCancel(wnd, "OK", 254, 312)
	parse := func(box *ui.CheckBox, edit *ui.Edit) (int, bool) {
		if !box.IsChecked() {
			return 0, true
		}
		n, err := strconv.Atoi(strings.TrimSpace(edit.Text()))
		if err != nil || n < 1 || n > config.MaxMinutes {
			a.msgBox(fmt.Sprintf("Enter a number of minutes from 1 to %d.", config.MaxMinutes), co.MB_ICONEXCLAMATION)
			edit.Focus()
			edit.SetSelection(0, -1)
			return 0, false
		}
		return n, true
	}
	ok.On().BnClicked(func() {
		idle, valid := parse(idleBox, idleEdit)
		if !valid {
			return
		}
		life, valid := parse(lifeBox, lifeEdit)
		if !valid {
			return
		}
		cfg.IdleMinutes, cfg.LifetimeMinutes = idle, life
		cfg.LockWithWindows = withWindows.IsChecked()
		cfg.Confirm = confirm.IsChecked()
		cfg.Pageant = pageant.IsChecked()
		closeModal(wnd)
		a.applyPolicy()
		if err := a.applyPageant(); err != nil {
			cfg.Pageant = false
			text := "Cannot answer as Pageant.\n\n" + err.Error()
			if errors.Is(err, endpoint.ErrPageantRunning) {
				text = "PuTTY's Pageant is running, and only one program can answer as Pageant. Close Pageant and switch this setting on again."
			}
			a.msgBox(text, co.MB_ICONEXCLAMATION)
		}
		if err := a.setAutostart(autostart.IsChecked()); err != nil {
			a.msgBox("Could not change the start with Windows.\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
		}
		a.saveSettings()
		a.kr.Expire() // a shorter time can be over already
	})
	var bold uintptr
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		bold = boldFont(lockHead, useHead, startHead)
		idleEdit.LimitText(5)
		lifeEdit.LimitText(5)
		return 0
	})
	a.showModal(wnd)
	deleteObject(bold)
}

// pickKeyFile shows a file dialog for a private key. It opens in the .ssh
// folder of the user, which Explorer does not make easy to find.
func (a *App) pickKeyFile() (string, bool) {
	a.blocked++
	defer func() { a.blocked-- }()
	rel := win.NewOleReleaser()
	defer rel.Release()

	var fod *winsh.IFileOpenDialog
	if err := win.CoCreateInstance(rel, &cosh.CLSID_FileOpenDialog, nil, co.CLSCTX_INPROC_SERVER, &fod); err != nil {
		return "", false
	}
	opts, _ := fod.GetOptions()
	_ = fod.SetOptions(opts | cosh.FOS_FORCEFILESYSTEM | cosh.FOS_FILEMUSTEXIST | cosh.FOS_FORCESHOWHIDDEN)
	_ = fod.SetTitle("Add a private key")
	if home, err := os.UserHomeDir(); err == nil {
		var folder *winsh.IShellItem
		if winsh.SHCreateItemFromParsingName(rel, filepath.Join(home, ".ssh"), &folder) == nil {
			_ = fod.SetDefaultFolder(folder)
		}
	}
	if ok, _ := fod.Show(a.owner().Hwnd()); !ok {
		return "", false
	}
	item, err := fod.GetResult(rel)
	if err != nil {
		return "", false
	}
	path, err := item.GetDisplayName(cosh.SIGDN_FILESYSPATH)
	return path, err == nil
}
