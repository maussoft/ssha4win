//go:build windows

package ui

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maussoft/ssha4win/internal/config"
	"github.com/maussoft/ssha4win/internal/endpoint"
	"github.com/maussoft/ssha4win/internal/sshagent"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

const (
	appName = "ssha4win"
	repoURL = "https://github.com/maussoft/ssha4win"
	author  = "Maussoft B.V."

	// The icons, RT_GROUP_ICON in winres/winres.json.
	iconApp    = 1 // a green key: the program, and in the tray "a key is unlocked"
	iconLocked = 2 // a grey key: every key is locked
	iconBusy   = 3 // an amber key: a signature is being made

	wmTray = co.WM_APP + 1 // from the tray icon
	wmRun  = co.WM_APP + 2 // run what post queued

	timerExpire = 1 // look for keys whose time is up
	timerPulse  = 2 // end of the amber icon
	timerTray   = 3 // try again to add the tray icon

	expireEvery = 5000 // milliseconds
	pulseTime   = 800
)

// Messages and their arguments that windigo has no names for.
const (
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmContextMenu = 0x007B

	wtsConsoleDisconnect = 0x2
	wtsRemoteDisconnect  = 0x4
	wtsSessionLogoff     = 0x6
	wtsSessionLock       = 0x7
	pbtApmSuspend        = 0x4
)

// Menu commands. The keys of the list take a range each.
const (
	cmdUnlockAll uint16 = 100 + iota
	cmdLockAll
	cmdAdd
	cmdSettings
	cmdUpdate
	cmdAbout
	cmdQuit

	cmdKey    uint16 = 1000 // + the index of the key: unlock or lock it
	cmdRemove uint16 = 2000 // + the index of the key: take it out of the list
	maxKeys          = 1000
)

// App is the program: the agent with its tray icon.
type App struct {
	wnd      *ui.Main // hidden, receives the messages
	version  string
	cfg      *config.Settings
	cfgDir   string
	demo     bool // made-up keys that nothing can use, and nothing is saved
	kr       *sshagent.Keyring
	listener *endpoint.Listener
	pageant  *endpoint.Pageant

	// What other goroutines need to reach the window.
	hwnd    atomic.Uintptr
	thread  uint32 // of the window
	queueMu sync.Mutex
	queue   []func()

	tray tray

	// The dialogs that are open, the innermost last, and how many things
	// are open at all that the user has to answer first.
	modals  []*ui.Modal
	blocked int

	menuOpen   bool
	confirms   []*confirmation // sign requests that wait for the user
	confirming bool
}

// Options are the command line arguments.
type Options struct {
	// Autostart tells that Windows started the program when the user
	// signed in: nothing is shown, and it ends when that is switched off.
	Autostart bool
	// Demo starts with keys that are made up, for screenshots. Programs
	// cannot reach them, and nothing is read or saved.
	Demo bool
}

// Run starts the agent and shows the tray icon. It returns the exit code
// when the user quits.
func Run(version string, opts Options) int {
	a := &App{version: version, demo: opts.Demo}
	var first bool
	if a.demo {
		a.cfg = config.Default()
	} else {
		a.cfgDir, _ = config.Dir()
		a.cfg, first = config.Load(a.cfgDir)
	}
	if opts.Autostart && !a.cfg.Autostart {
		return 0
	}
	if !a.demo && !singleInstance() {
		if !opts.Autostart {
			win.HWND(0).MessageBox(appName+" is already running. Its icon, a key, is in the notification area of the taskbar.",
				appName, co.MB_ICONINFORMATION)
		}
		return 0
	}
	initTheme()

	a.kr = sshagent.New()
	a.kr.OnChange = func() { a.post(a.refresh) }
	a.kr.OnSign = func(ev sshagent.SignEvent) { a.post(func() { a.signed(ev) }) }
	a.kr.Confirm = a.confirm
	a.kr.KnownHost = knownHost
	a.applyPolicy()
	if a.demo {
		a.demoKeys()
	} else if first {
		home, _ := os.UserHomeDir()
		for _, path := range config.DefaultKeys(home) {
			a.kr.AddFile(path) // what is not a key is left out
		}
	} else {
		a.kr.Restore(a.cfg.Keys)
	}

	if a.demo {
		return a.run(false)
	}
	var err error
	if a.listener, err = endpoint.ListenPipe(endpoint.PipeName); err != nil {
		text := "Cannot open " + endpoint.PipeName + ".\n\n" + err.Error()
		if errors.Is(err, endpoint.ErrPipeInUse) {
			text = "Another SSH agent is running: the pipe " + endpoint.PipeName + " is in use.\n\n" +
				"When it is the agent of Windows, stop it in an administrator PowerShell and start " + appName + " again:\n\n" +
				"Stop-Service ssh-agent\nSet-Service ssh-agent -StartupType Disabled"
		}
		win.HWND(0).MessageBox(text, appName, co.MB_ICONEXCLAMATION)
		return 1
	}
	return a.run(first)
}

// run makes the window and handles its messages until the user quits.
func (a *App) run(first bool) int {
	a.wnd = ui.NewMain(ui.OptsMain().
		Title(appName).
		ClassName(appName).
		ClassIconId(iconApp).
		Style(co.WS_POPUP).
		ExStyle(co.WS_EX_TOOLWINDOW).
		Size(0, 0).
		CmdShow(co.SW_HIDE))
	a.events(first)
	return a.wnd.RunAsMain()
}

// singleInstance reports whether this is the only ssha4win of the session.
// The mutex is kept until the program ends.
func singleInstance() bool {
	_, err := windows.CreateMutex(nil, false, utf16Ptr(`Local\`+appName))
	return !errors.Is(err, windows.ERROR_ALREADY_EXISTS)
}

// knownHost finds the name of a server in the known_hosts files of ssh.
func knownHost(key ssh.PublicKey) string {
	var files []string
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "known_hosts2"))
	}
	if data := os.Getenv("ProgramData"); data != "" {
		files = append(files, filepath.Join(data, "ssh", "ssh_known_hosts"))
	}
	return sshagent.LookupHost(files, key)
}

// post runs a function on the thread of the window, later. It is how the
// goroutines of the client connections reach the user interface.
func (a *App) post(fn func()) {
	a.queueMu.Lock()
	a.queue = append(a.queue, fn)
	a.queueMu.Unlock()
	if h := win.HWND(a.hwnd.Load()); h != 0 {
		h.PostMessage(wmRun, 0, 0)
	}
}

func (a *App) runQueue() {
	for {
		a.queueMu.Lock()
		if len(a.queue) == 0 {
			a.queueMu.Unlock()
			return
		}
		fn := a.queue[0]
		a.queue = a.queue[1:]
		a.queueMu.Unlock()
		fn()
	}
}

func (a *App) events(first bool) {
	on := a.wnd.On()
	on.WmCreate(func(_ ui.WmCreate) int {
		h := a.wnd.Hwnd()
		a.thread = win.GetCurrentThreadId()
		a.hwnd.Store(uintptr(h))
		allowDark(h) // for the menu
		a.tray.load(h)
		a.refresh()
		procWTSRegisterSessionNotification.Call(uintptr(h), 0) // NOTIFY_FOR_THIS_SESSION
		a.applyPageant()
		h.SetTimer(timerExpire, expireEvery)
		if a.demo {
			go a.demoRequest()
		} else {
			go endpoint.Serve(a.listener, a.kr)
		}
		if first {
			a.saveSettings() // from now on it is not the first run
			a.tray.balloon(appName+" is running", "Click the key in the notification area to unlock a key for ssh and Git.")
		}
		a.runQueue()
		return 0
	})
	on.Wm(wmRun, func(ui.Wm) uintptr {
		a.runQueue()
		return 0
	})
	on.Wm(wmTray, func(p ui.Wm) uintptr {
		switch uint32(p.LParam) & 0xffff {
		case wmLButtonUp, wmRButtonUp, wmContextMenu:
			a.showMenu()
		}
		return 0
	})
	// Explorer started again, and its taskbar lost the icons.
	if created, err := win.RegisterWindowMessage("TaskbarCreated"); err == nil {
		on.Wm(created, func(ui.Wm) uintptr {
			a.tray.added = false
			a.refresh()
			return 0
		})
	}
	on.WmTimer(timerExpire, func() { a.kr.Expire() })
	on.WmTimer(timerPulse, func() {
		a.wnd.Hwnd().KillTimer(timerPulse)
		a.tray.busy = false
		a.refresh()
	})
	on.WmTimer(timerTray, func() {
		a.wnd.Hwnd().KillTimer(timerTray)
		a.refresh()
	})

	// Windows is locked, goes to sleep or ends the session.
	on.Wm(co.WM_WTSSESSION_CHANGE, func(p ui.Wm) uintptr {
		switch p.WParam {
		case wtsSessionLock, wtsSessionLogoff, wtsConsoleDisconnect, wtsRemoteDisconnect:
			a.windowsLocked()
		}
		return 0
	})
	on.Wm(co.WM_POWERBROADCAST, func(p ui.Wm) uintptr {
		if p.WParam == pbtApmSuspend {
			a.windowsLocked()
		}
		return 1
	})
	on.Wm(co.WM_QUERYENDSESSION, func(ui.Wm) uintptr { return 1 })
	on.Wm(co.WM_ENDSESSION, func(p ui.Wm) uintptr {
		if p.WParam != 0 {
			// The session ends, or an installer asks the program to close
			// so that it can replace it. Quit as from the menu, which
			// wipes the keys.
			a.wnd.Hwnd().DestroyWindow()
		}
		return 0
	})

	for _, msg := range []co.WM{wmSettingChange, co.WM_SYSCOLORCHANGE, co.WM_THEMECHANGED} {
		on.Wm(msg, func(p ui.Wm) uintptr {
			if loadTheme() {
				allowDark(a.wnd.Hwnd())
			}
			return a.wnd.Hwnd().DefWindowProc(p.Msg, p.WParam, p.LParam)
		})
	}

	on.WmDestroy(func() {
		h := a.wnd.Hwnd()
		if a.listener != nil {
			a.listener.Close()
		}
		if a.pageant != nil {
			a.pageant.Close()
			a.pageant = nil
		}
		a.kr.LockAll()
		for _, c := range a.confirms {
			c.answer <- false
		}
		a.confirms = nil
		h.KillTimer(timerExpire)
		procWTSUnRegisterSessionNotification.Call(uintptr(h))
		a.tray.remove()
		a.hwnd.Store(0)
	})
}

// windowsLocked locks the keys with Windows, when that is wanted.
func (a *App) windowsLocked() {
	if a.cfg.LockWithWindows {
		a.kr.LockAll()
	}
}

// applyPolicy gives the settings to the agent.
func (a *App) applyPolicy() {
	a.kr.SetPolicy(sshagent.Policy{
		IdleLock: minutes(a.cfg.IdleMinutes),
		MaxLife:  minutes(a.cfg.LifetimeMinutes),
		Confirm:  a.cfg.Confirm,
	})
}

// applyPageant starts or stops answering as Pageant. It reports whether
// the setting could be followed, which is not so when PuTTY's Pageant runs.
func (a *App) applyPageant() error {
	if a.demo {
		return nil
	}
	switch {
	case a.cfg.Pageant && a.pageant == nil:
		p, err := endpoint.StartPageant(a.kr.Handle)
		if err != nil {
			return err
		}
		a.pageant = p
	case !a.cfg.Pageant && a.pageant != nil:
		a.pageant.Close()
		a.pageant = nil
	}
	return nil
}

func (a *App) saveSettings() {
	if a.demo {
		return
	}
	if err := a.cfg.Save(a.cfgDir); err != nil {
		a.msgBox("Could not save the settings.\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
	}
}

// refresh shows the state of the keys in the tray icon, and saves the list
// when it changed.
func (a *App) refresh() {
	h := win.HWND(a.hwnd.Load())
	if h == 0 {
		return
	}
	total, unlocked := a.kr.Counts()
	var tip string
	switch {
	case total == 0:
		tip = appName + ": no keys"
	case unlocked == 0 && total == 1:
		tip = appName + ": the key is locked"
	case unlocked == 0:
		tip = fmt.Sprintf("%s: all %d keys are locked", appName, total)
	default:
		tip = fmt.Sprintf("%s: %d of %d keys unlocked", appName, unlocked, total)
	}
	if a.tray.last != "" {
		tip += "\n" + a.tray.last
	}
	if !a.tray.show(unlocked > 0, tip) {
		h.SetTimer(timerTray, 2000) // the taskbar is not there yet
	}
	if paths := a.kr.Paths(); !slices.Equal(paths, a.cfg.Keys) {
		a.cfg.Keys = paths
		a.saveSettings()
	}
}

// signed shows a sign request that was answered: the icon turns amber for
// a moment and the tooltip tells what the key was used for.
func (a *App) signed(ev sshagent.SignEvent) {
	h := win.HWND(a.hwnd.Load())
	if h == 0 {
		return
	}
	what := ev.Key.Name + ": " + ev.What()
	clock := ev.Time.Local().Format("15:04")
	switch {
	case ev.Err == nil:
		a.tray.last = "Used " + clock + ", " + what
		a.tray.busy = true
		h.SetTimer(timerPulse, pulseTime)
	case errors.Is(ev.Err, sshagent.ErrDenied):
		a.tray.last = "Denied " + clock + ", " + what
	}
	a.refresh()
}

// menuText makes a text safe for a menu, where & underlines a letter.
func menuText(s string) string { return strings.ReplaceAll(s, "&", "&&") }

// showMenu shows the menu of the tray icon and runs what was chosen.
func (a *App) showMenu() {
	h := a.wnd.Hwnd()
	if a.blocked > 0 { // a dialog is open: show that instead
		h.GetLastActivePopup().SetForegroundWindow()
		return
	}
	if a.menuOpen {
		return
	}
	keys := a.kr.Keys()
	if len(keys) > maxKeys {
		keys = keys[:maxKeys]
	}
	menu, err := win.CreatePopupMenu()
	if err != nil {
		return
	}
	defer menu.DestroyMenu() // with the submenu
	remove, _ := win.CreatePopupMenu()
	enabled := func(on bool) uintptr {
		if on {
			return mfString
		}
		return mfString | mfGrayed
	}
	unlocked := 0
	for i, k := range keys {
		flags := uintptr(mfString)
		if k.Unlocked {
			flags |= mfChecked
			unlocked++
		}
		appendMenu(menu, flags, uintptr(cmdKey)+uintptr(i), menuText(k.String()))
		appendMenu(remove, mfString, uintptr(cmdRemove)+uintptr(i), menuText(k.Name))
	}
	if len(keys) == 0 {
		appendMenu(menu, mfString|mfGrayed, 0, "No keys")
	}
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, enabled(unlocked < len(keys)), uintptr(cmdUnlockAll), "&Unlock all...")
	appendMenu(menu, enabled(unlocked > 0), uintptr(cmdLockAll), "&Lock all")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, uintptr(cmdAdd), "&Add key from file...")
	appendMenu(menu, mfPopup|enabled(len(keys) > 0), uintptr(remove), "&Remove key")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, uintptr(cmdSettings), "&Settings...")
	appendMenu(menu, mfString, uintptr(cmdUpdate), "&Check for updates...")
	appendMenu(menu, mfString, uintptr(cmdAbout), "A&bout "+appName)
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, uintptr(cmdQuit), "&Quit")

	// The window has to be in the foreground, or the menu does not close
	// when the user clicks next to it.
	pt, _ := win.GetCursorPos()
	h.SetForegroundWindow()
	a.menuOpen = true
	id, _ := menu.TrackPopupMenu(co.TPM_RETURNCMD|co.TPM_RIGHTBUTTON, int(pt.X), int(pt.Y), h)
	a.menuOpen = false
	h.PostMessage(co.WM_NULL, 0, 0)

	a.command(uint16(id), keys)
	a.nextConfirm() // a question that waited for the menu to close
}

func (a *App) command(id uint16, keys []sshagent.KeyInfo) {
	slog.Debug("menu", "id", id)
	switch {
	case id >= cmdRemove && int(id-cmdRemove) < len(keys):
		a.removeKey(keys[id-cmdRemove])
	case id >= cmdKey && int(id-cmdKey) < len(keys):
		if k := keys[id-cmdKey]; k.Unlocked {
			a.kr.Lock(k.ID)
		} else {
			a.unlock(k)
		}
	case id == cmdUnlockAll:
		a.unlockAll()
	case id == cmdLockAll:
		a.kr.LockAll()
	case id == cmdAdd:
		a.addKey()
	case id == cmdSettings:
		a.showSettings()
	case id == cmdUpdate:
		a.checkForUpdates()
	case id == cmdAbout:
		a.showAbout()
	case id == cmdQuit:
		a.wnd.Hwnd().DestroyWindow()
	}
}

// unlock unlocks a key, with a question for its passphrase when it has
// one. It reports whether the key is unlocked.
func (a *App) unlock(k sshagent.KeyInfo) bool {
	// Also for a key that looks encrypted: the file may have changed.
	err := a.kr.Unlock(k.ID, nil)
	switch {
	case err == nil:
		return true
	case errors.Is(err, sshagent.ErrPassphrase):
		return a.askPassphrase(k, 0, func(passphrase []byte) error { return a.kr.Unlock(k.ID, passphrase) })
	}
	a.msgBox("Cannot unlock "+k.Name+".\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
	return false
}

// unlockAll unlocks every key. A passphrase that the user enters is tried
// on all keys that are still locked, so keys with the same passphrase need
// one question.
func (a *App) unlockAll() {
	var locked []sshagent.KeyInfo
	var failed []string
	for _, k := range a.kr.Keys() {
		if k.Unlocked {
			continue
		}
		switch err := a.kr.Unlock(k.ID, nil); {
		case err == nil:
		case errors.Is(err, sshagent.ErrPassphrase):
			locked = append(locked, k)
		default:
			failed = append(failed, k.Name+": "+err.Error())
		}
	}
	for len(locked) > 0 {
		first, rest := locked[0], locked[1:]
		ok := a.askPassphrase(first, len(rest), func(passphrase []byte) error {
			if err := a.kr.Unlock(first.ID, passphrase); err != nil {
				return err
			}
			locked = nil
			for _, k := range rest {
				if a.kr.Unlock(k.ID, passphrase) != nil {
					locked = append(locked, k)
				}
			}
			return nil
		})
		if !ok {
			break
		}
	}
	if len(failed) > 0 {
		a.msgBox("Some keys could not be unlocked.\n\n"+strings.Join(failed, "\n"), co.MB_ICONEXCLAMATION)
	}
}

// addKey asks for a key file, puts it in the list and unlocks it.
func (a *App) addKey() {
	path, ok := a.pickKeyFile()
	if !ok {
		return
	}
	k, err := a.kr.AddFile(path)
	switch {
	case errors.Is(err, sshagent.ErrDuplicate):
		// It is in the list, so adding it is a way to say: this one.
	case err != nil:
		a.msgBox("Cannot add "+filepath.Base(path)+".\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
		return
	}
	a.refresh() // saves the list
	if !k.Unlocked {
		a.unlock(k)
	}
}

func (a *App) removeKey(k sshagent.KeyInfo) {
	text := "Remove " + k.Name + " from the list?"
	if k.Path != "" {
		text += "\n\nThe key file stays where it is:\n" + k.Path
	}
	if a.msgBox(text, co.MB_YESNO|co.MB_ICONQUESTION) == co.ID_YES {
		a.kr.Remove(k.ID)
	}
}
